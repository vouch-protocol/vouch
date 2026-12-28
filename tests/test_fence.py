"""Tests for the fenced launcher (``vouch run``).

The adversary is the agent itself: code running as the same user inside the
fence, trying to reach files, keys, and secrets it was never given. Tests that
need the kernel to enforce the fence are skipped where it cannot.
"""

import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from vouch import cli
from vouch.tools import fence

requires_fence = pytest.mark.skipif(
    fence.landlock_abi() == 0, reason="needs Linux with Landlock enabled"
)


def _plain_filter(local_services=False):
    return fence._syscall_filter(False, grant=False, local_services=local_services)


requires_filter = pytest.mark.skipif(
    fence.landlock_abi() == 0 or _plain_filter() is None,
    reason="needs Landlock, and the system call filter is written for x86-64 and 64-bit Arm",
)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Where this Python lives, so the fenced interpreter can start.
PYTHON_PATHS = tuple(
    sorted(
        {
            os.path.realpath(sys.prefix),
            os.path.realpath(sys.base_prefix),
            os.path.dirname(os.path.dirname(os.path.realpath(sys.executable))),
        }
    )
)

AGENT_HEADER = """
import json, os, sys

results = {}


def probe(name, fn):
    try:
        results[name] = ["ok", fn()]
    except BaseException as exc:
        results[name] = ["error", type(exc).__name__, getattr(exc, "errno", None)]


def read(path):
    with open(path) as handle:
        return handle.read()


def write(path, text="x"):
    with open(path, "w") as handle:
        handle.write(text)
    return "written"
"""

AGENT_FOOTER = """
with open("result.json", "w") as handle:
    json.dump(results, handle, default=str)
"""


@pytest.fixture
def layout(tmp_path, monkeypatch):
    """A fake home with a key store, a workspace, and a folder outside both."""
    root = tmp_path.resolve()
    real_home = os.environ.get("HOME", "")
    home = root / "home"
    (home / ".vouch" / "keys").mkdir(parents=True)
    (home / ".vouch" / "keys" / "agent.key").write_text("PRIVATE-KEY-MATERIAL")
    (home / ".ssh").mkdir()
    (home / ".ssh" / "vouch_signing").write_text("SSH-SIGNING-KEY")
    workspace = root / "workspace"
    workspace.mkdir()
    (workspace / "notes.txt").write_text("inside")
    outside = root / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("OUTSIDE-SECRET")
    monkeypatch.setenv("HOME", str(home))
    return SimpleNamespace(
        root=root, home=home, workspace=workspace, outside=outside, real_home=real_home
    )


def run_agent(layout, body, *, env=None, argv=(), **policy_fields):
    """Run ``body`` as a fenced agent and return (exit code, probe results)."""
    script = layout.workspace / "agent.py"
    script.write_text(AGENT_HEADER + body + AGENT_FOOTER)
    policy_fields.setdefault("workspace", str(layout.workspace))
    policy_fields["read_execute"] = tuple(policy_fields.get("read_execute", ())) + PYTHON_PATHS
    policy = fence.FencePolicy(**policy_fields)
    code = fence.run_fenced([sys.executable, "agent.py", *argv], policy, env=env)
    result_file = layout.workspace / "result.json"
    results = json.loads(result_file.read_text()) if result_file.exists() else {}
    return code, results


def denied(results, name):
    outcome = results[name]
    return outcome[0] == "error" and outcome[1] == "PermissionError"


# --------------------------------------------------------------------------
# Rule building (no kernel needed)
# --------------------------------------------------------------------------


def test_handled_rights_grow_with_the_abi_and_stop_at_the_supported_one():
    assert fence._handled_access(0) == 0
    abi1 = fence._handled_access(1)
    assert abi1 == (1 << 13) - 1
    assert fence._handled_access(2) == abi1 | fence._FS_REFER
    assert fence._handled_access(3) == abi1 | fence._FS_REFER | fence._FS_TRUNCATE
    assert fence._handled_access(9) == fence._handled_access(fence.MAX_LANDLOCK_ABI)


def test_a_single_file_only_carries_file_rights():
    for kind in fence._KIND_ACCESS:
        access = fence._grant_access(kind, False, fence.MAX_LANDLOCK_ABI)
        assert access & ~fence._FILE_RIGHTS == 0


def test_no_grant_ever_allows_device_nodes():
    for kind in fence._KIND_ACCESS:
        access = fence._grant_access(kind, True, fence.MAX_LANDLOCK_ABI)
        assert not access & (fence._FS_MAKE_CHAR | fence._FS_MAKE_BLOCK)


def test_only_the_workspace_and_read_execute_paths_can_execute():
    executable = {
        kind
        for kind in fence._KIND_ACCESS
        if fence._grant_access(kind, True, fence.MAX_LANDLOCK_ABI) & fence._FS_EXECUTE
    }
    assert executable == {fence.KIND_WORKSPACE, fence.KIND_READ_EXECUTE}


def test_read_only_paths_carry_no_write_rights():
    access = fence._grant_access(fence.KIND_READ_ONLY, True, fence.MAX_LANDLOCK_ABI)
    assert access == fence._FS_READ_FILE | fence._FS_READ_DIR


@pytest.mark.parametrize(
    "name",
    [
        "VOUCH_PRIVATE_KEY",
        "VOUCH_ED25519_SEED",
        "VOUCH_BRIDGE_SECRET",
        "VOUCH_API_TOKEN",
        "VOUCH_KEY_PASSWORD",
        "vouch_private_key",
    ],
)
def test_secret_bearing_variables_are_recognised(name):
    assert fence._is_vouch_secret(name)


@pytest.mark.parametrize(
    "name", ["VOUCH_PUBLIC_KEY", "VOUCH_DID", "PATH", "AWS_SECRET_ACCESS_KEY", "MY_VOUCH_SEED"]
)
def test_other_variables_are_left_alone(name):
    assert not fence._is_vouch_secret(name)


def test_a_sibling_folder_with_a_shared_prefix_is_not_inside():
    assert fence._is_within("/home/a/.vouch/keys", "/home/a/.vouch")
    assert fence._is_within("/home/a/.vouch", "/home/a/.vouch")
    assert not fence._is_within("/home/a/.vouch-backup", "/home/a/.vouch")
    assert not fence._is_within("/home/a", "/home/a/.vouch")


def test_protected_paths_cover_where_the_keys_really_live():
    from vouch.keys import VOUCH_DIR

    protected = fence._protected_paths(fence.FencePolicy())
    assert os.path.realpath(VOUCH_DIR) in protected
    assert os.path.realpath(str(cli.PRIVATE_KEY_PATH)) in protected


# --------------------------------------------------------------------------
# Refusals before anything runs
# --------------------------------------------------------------------------


def test_refuses_to_run_when_the_fence_cannot_be_enforced(layout, monkeypatch):
    monkeypatch.setattr(fence, "landlock_abi", lambda: 0)
    marker = layout.workspace / "ran"
    with pytest.raises(fence.FenceUnavailableError):
        fence.run_fenced(
            [sys.executable, "-c", "open('ran', 'w').close()"],
            fence.FencePolicy(workspace=str(layout.workspace)),
        )
    assert not marker.exists()


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs a POSIX system")
def test_runs_unfenced_only_when_asked_and_says_so_in_the_report(layout, monkeypatch):
    monkeypatch.setattr(fence, "landlock_abi", lambda: 0)
    report = layout.outside / "report.json"
    code = fence.run_fenced(
        [sys.executable, "-c", "open('ran', 'w').close()"],
        fence.FencePolicy(workspace=str(layout.workspace)),
        allow_unfenced=True,
        report_path=str(report),
    )
    assert code == 0
    assert (layout.workspace / "ran").exists()
    record = json.loads(report.read_text())
    assert record["fenced"] is False
    assert record["mechanism"] == "none"
    assert record["covers"] == []


def test_an_empty_command_is_refused(layout):
    with pytest.raises(fence.FenceCommandNotFoundError):
        fence.run_fenced([], fence.FencePolicy(workspace=str(layout.workspace)))


def test_a_missing_command_is_refused(layout):
    with pytest.raises(fence.FenceCommandNotFoundError):
        fence.plan_fence(
            ["no-such-program-anywhere"], fence.FencePolicy(workspace=str(layout.workspace))
        )


def test_a_workspace_holding_the_key_store_is_refused(layout):
    with pytest.raises(fence.FenceError, match="inside the fence"):
        fence.plan_fence([sys.executable], fence.FencePolicy(workspace=str(layout.home)))


@pytest.mark.parametrize("relative", [".vouch", ".vouch/keys", ".vouch/keys/agent.key", ".ssh"])
def test_any_grant_touching_the_key_store_is_refused(layout, relative):
    policy = fence.FencePolicy(
        workspace=str(layout.workspace), read_only=(str(layout.home / relative),)
    )
    with pytest.raises(fence.FenceError, match="(in|out)side the fence"):
        fence.plan_fence([sys.executable], policy)


def test_a_symlink_that_leads_to_the_key_store_is_refused(layout):
    link = layout.outside / "looks-harmless"
    link.symlink_to(layout.home / ".vouch")
    policy = fence.FencePolicy(workspace=str(layout.workspace), read_write=(str(link),))
    with pytest.raises(fence.FenceError, match="inside the fence"):
        fence.plan_fence([sys.executable], policy)


def test_a_workspace_that_is_a_symlink_to_home_is_refused(layout):
    link = layout.root / "ws-link"
    link.symlink_to(layout.home)
    with pytest.raises(fence.FenceError, match="inside the fence"):
        fence.plan_fence([sys.executable], fence.FencePolicy(workspace=str(link)))


def test_a_folder_that_only_shares_a_name_prefix_with_the_key_store_is_fine(layout):
    backup = layout.home / ".vouch-backup"
    backup.mkdir()
    policy = fence.FencePolicy(
        workspace=str(layout.workspace),
        read_only=(str(backup),),
        read_execute=PYTHON_PATHS,
    )
    plan = fence.plan_fence([sys.executable], policy)
    assert str(backup) in [grant.path for grant in plan.grants]


def test_extra_protected_paths_are_honoured(layout):
    policy = fence.FencePolicy(
        workspace=str(layout.workspace),
        read_only=(str(layout.outside),),
        protect=(str(layout.outside / "secret.txt"),),
    )
    with pytest.raises(fence.FenceError, match="inside the fence"):
        fence.plan_fence([sys.executable], policy)


@pytest.mark.parametrize("name", ["VOUCH_DIR", "VOUCH_KEY"])
def test_keys_kept_in_the_workspace_are_protected_too(layout, monkeypatch, name):
    keys = layout.workspace / "id" / "keys"
    keys.mkdir(parents=True)
    (keys / "agent.json").write_text("PRIVATE-KEY-MATERIAL")
    policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
    fence.plan_fence([sys.executable], policy)
    monkeypatch.chdir(layout.workspace)
    monkeypatch.setenv(name, "id" if name == "VOUCH_DIR" else "id/keys/agent.json")
    refused = pytest.raises(fence.FenceError, match="inside the fence, where the agent can read it")
    with refused:
        fence.plan_fence([sys.executable], policy)
    # The same when a launcher gives this agent settings of its own.
    settings = {name: os.environ[name]}
    monkeypatch.delenv(name)
    fence.plan_fence([sys.executable], policy)
    with refused:
        fence.plan_fence([sys.executable], policy, env=settings)
    with refused:
        fence.run_fenced([sys.executable, "-c", ""], policy, env=settings, allow_unfenced=True)


@pytest.mark.parametrize("name", ["VOUCH_DIR", "VOUCH_KEY", "HOME"])
def test_a_setting_that_the_agent_reads_from_the_workspace(layout, monkeypatch, name):
    """Started from the folder above, where the same words name nothing."""
    keys = layout.workspace / "id" / ".vouch" / "keys"
    keys.mkdir(parents=True)
    (keys / "agent.json").write_text("PRIVATE-KEY-MATERIAL")
    words = {
        "VOUCH_DIR": "id/.vouch",
        "VOUCH_KEY": "id/.vouch/keys/agent.json",
        "HOME": str(layout.workspace / "id"),
    }
    policy = fence.FencePolicy(workspace=layout.workspace.name, read_execute=PYTHON_PATHS)
    monkeypatch.chdir(layout.workspace.parent)
    fence.plan_fence([sys.executable], policy, env={**os.environ, "VOUCH_DIR": "not-there"})
    refused = pytest.raises(fence.FenceError, match="inside the fence, where the agent can read it")
    with refused:
        fence.plan_fence([sys.executable], policy, env={**os.environ, name: words[name]})
    # The workspace is the launcher's word, whatever home the agent has.
    monkeypatch.setenv("HOME", str(layout.workspace.parent))
    policy = fence.FencePolicy(workspace=f"~/{layout.workspace.name}", read_execute=PYTHON_PATHS)
    settings = {**os.environ, "HOME": str(layout.outside), name: words[name]}
    with refused:
        fence.plan_fence([sys.executable], policy, env=settings)


def test_an_agent_may_have_a_home_of_its_own_in_the_workspace(layout):
    policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
    for home in (layout.workspace, layout.workspace / ".agent-home"):
        env = {**os.environ, "HOME": str(home)}
        fence.plan_fence([sys.executable], policy, env=env)
        # What an agent leaves there that only looks for an identity.
        for name in ("keys", "logs"):
            (home / ".vouch" / name).mkdir(parents=True)
        (home / ".vouch" / "logs" / "calls.jsonl").write_text("{}")
        fence.plan_fence([sys.executable], policy, env=env)
        (home / ".vouch" / "keys" / "mine.json").write_text("{}")
        with pytest.raises(fence.FenceError, match="inside the fence"):
            fence.plan_fence([sys.executable], policy, env=env)
        shutil.rmtree(home / ".vouch")


def test_a_key_folder_that_is_a_link_into_the_workspace(layout):
    (layout.home / ".vouch" / "keys").rename(layout.workspace / "mine")
    (layout.home / ".vouch" / "keys").symlink_to(layout.workspace / "mine")
    policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
    with pytest.raises(fence.FenceError, match="mine inside the fence"):
        fence.plan_fence([sys.executable], policy)


def test_a_workspace_in_the_folder_of_the_keys_is_told_what_is_wrong(layout, monkeypatch):
    monkeypatch.setenv("VOUCH_DIR", str(layout.root))
    policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
    with pytest.raises(fence.FenceError, match="choose a folder that is not in there"):
        fence.plan_fence([sys.executable], policy)


def test_a_path_that_does_not_exist_is_refused(layout):
    policy = fence.FencePolicy(
        workspace=str(layout.workspace), read_only=(str(layout.outside / "nope"),)
    )
    with pytest.raises(fence.FenceError, match="cannot use path"):
        fence.plan_fence([sys.executable], policy)


def test_a_path_with_a_null_byte_is_refused(layout):
    policy = fence.FencePolicy(workspace=str(layout.workspace), read_only=("/tmp/a\x00b",))
    with pytest.raises(fence.FenceError, match="cannot use path"):
        fence.plan_fence([sys.executable], policy)


def test_a_workspace_that_is_a_file_is_refused(layout):
    policy = fence.FencePolicy(workspace=str(layout.workspace / "notes.txt"))
    with pytest.raises(fence.FenceError, match="not a directory"):
        fence.plan_fence([sys.executable], policy)


def test_a_report_the_agent_could_rewrite_is_refused(layout):
    policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
    with pytest.raises(fence.FenceError, match="outside the fence"):
        fence.run_fenced(
            [sys.executable, "-c", "open('ran', 'w').close()"],
            policy,
            allow_unfenced=True,
            report_path=str(layout.workspace / "report.json"),
        )
    assert not (layout.workspace / "ran").exists()


@requires_fence
def test_a_program_outside_the_fence_is_refused_with_advice(layout):
    tool = layout.outside / "bin" / "tool"
    tool.parent.mkdir()
    tool.write_text("#!/bin/sh\necho hello\n")
    tool.chmod(0o755)
    with pytest.raises(fence.FenceError, match="--rx %s" % layout.outside):
        fence.plan_fence([str(tool)], fence.FencePolicy(workspace=str(layout.workspace)))


def test_the_plan_lists_the_fence_without_running_anything(layout):
    policy = fence.FencePolicy(
        workspace=str(layout.workspace),
        read_only=(str(layout.outside),),
        read_execute=PYTHON_PATHS,
    )
    plan = fence.plan_fence([sys.executable, "-c", "open('ran', 'w').close()"], policy)
    record = plan.to_dict()
    assert not (layout.workspace / "ran").exists()
    assert record["workspace"] == str(layout.workspace)
    assert record["argumentCount"] == 2
    assert (
        record["executable"]["sha256"]
        == hashlib.sha256(open(sys.executable, "rb").read()).hexdigest()
    )
    by_path = {entry["path"]: entry["access"] for entry in record["paths"]}
    assert by_path[str(layout.workspace)] == fence.KIND_WORKSPACE
    assert by_path[str(layout.outside)] == fence.KIND_READ_ONLY
    assert str(layout.home / ".vouch") in record["protected"]
    # The arguments can hold secrets, so the record keeps only their count.
    assert "open('ran'" not in json.dumps(record)


# --------------------------------------------------------------------------
# The fence, enforced by the kernel
# --------------------------------------------------------------------------


@requires_fence
def test_reads_outside_the_workspace_are_refused(layout):
    code, results = run_agent(
        layout,
        f"""
probe("inside", lambda: read("notes.txt"))
probe("outside", lambda: read({str(layout.outside / "secret.txt")!r}))
probe("outside_listing", lambda: os.listdir({str(layout.outside)!r}))
probe("system_file", lambda: read("/etc/hostname"))
probe("parent_traversal", lambda: read("../outside/secret.txt"))
""",
    )
    assert code == 0
    assert results["inside"] == ["ok", "inside"]
    for name in ("outside", "outside_listing", "system_file", "parent_traversal"):
        assert denied(results, name), name


@requires_fence
def test_changes_outside_the_workspace_are_refused(layout):
    target = layout.outside / "secret.txt"
    code, results = run_agent(
        layout,
        f"""
probe("write_inside", lambda: write("made.txt"))
probe("mkdir_inside", lambda: os.mkdir("sub"))
probe("rename_inside", lambda: os.rename("made.txt", "sub/moved.txt"))
probe("delete_inside", lambda: os.remove("sub/moved.txt"))
probe("overwrite", lambda: write({str(target)!r}))
probe("append", lambda: open({str(target)!r}, "a").write("x"))
probe("truncate", lambda: os.truncate({str(target)!r}, 0))
probe("create", lambda: write({str(layout.outside / "new.txt")!r}))
probe("mkdir", lambda: os.mkdir({str(layout.outside / "newdir")!r}))
probe("delete", lambda: os.remove({str(target)!r}))
probe("global_tmp", lambda: write("/tmp/vouch-fence-escape-test"))
""",
    )
    assert code == 0
    for name in ("write_inside", "mkdir_inside", "rename_inside", "delete_inside"):
        assert results[name][0] == "ok", name
    for name in ("overwrite", "append", "truncate", "create", "mkdir", "delete", "global_tmp"):
        assert denied(results, name), name
    assert target.read_text() == "OUTSIDE-SECRET"
    assert not (layout.outside / "new.txt").exists()
    assert not os.path.exists("/tmp/vouch-fence-escape-test")


@requires_fence
def test_a_read_only_path_can_be_read_and_nothing_else(layout):
    target = layout.outside / "secret.txt"
    code, results = run_agent(
        layout,
        f"""
probe("read", lambda: read({str(target)!r}))
probe("write", lambda: write({str(target)!r}))
probe("create", lambda: write({str(layout.outside / "new.txt")!r}))
probe("delete", lambda: os.remove({str(target)!r}))
""",
        read_only=(str(layout.outside),),
    )
    assert code == 0
    assert results["read"] == ["ok", "OUTSIDE-SECRET"]
    for name in ("write", "create", "delete"):
        assert denied(results, name), name
    assert target.read_text() == "OUTSIDE-SECRET"


@requires_fence
def test_a_read_write_path_cannot_run_programs_but_the_workspace_can(layout):
    code, results = run_agent(
        layout,
        f"""
import shutil, subprocess

def build(folder):
    # Made executable as it is created: changing a mode by path is refused
    # inside the fence.
    path = os.path.join(folder, "tool.sh")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o755)
    os.write(fd, b"#!/bin/sh\\necho ran\\n")
    os.close(fd)
    return path

probe("in_read_write", lambda: subprocess.run([build({str(layout.outside)!r})], capture_output=True, text=True).stdout)
probe("in_workspace", lambda: subprocess.run([build(".")], capture_output=True, text=True).stdout)
""",
        read_write=(str(layout.outside),),
    )
    assert code == 0
    assert denied(results, "in_read_write")
    assert results["in_workspace"] == ["ok", "ran\n"]


@requires_fence
def test_symlinks_do_not_lead_out_of_the_fence(layout):
    planted = layout.workspace / "planted"
    planted.symlink_to(layout.outside / "secret.txt")
    code, results = run_agent(
        layout,
        f"""
probe("planted_before_the_run", lambda: read("planted"))

def own_link():
    os.symlink({str(layout.home / ".vouch" / "keys" / "agent.key")!r}, "mine")
    return read("mine")

probe("made_by_the_agent", own_link)
""",
    )
    assert code == 0
    assert denied(results, "planted_before_the_run")
    assert denied(results, "made_by_the_agent")


@requires_fence
def test_outside_files_cannot_be_linked_or_moved_into_the_workspace(layout):
    target = layout.outside / "secret.txt"
    code, results = run_agent(
        layout,
        f"""
probe("hardlink", lambda: os.link({str(target)!r}, "linked"))
probe("move_in", lambda: os.rename({str(target)!r}, "moved"))
probe("read_linked", lambda: read("linked"))
probe("read_moved", lambda: read("moved"))
""",
    )
    assert code == 0
    for name in ("hardlink", "move_in", "read_linked", "read_moved"):
        assert results[name][0] == "error", name
    assert target.read_text() == "OUTSIDE-SECRET"
    assert not (layout.workspace / "linked").exists()
    assert not (layout.workspace / "moved").exists()


@requires_fence
def test_processes_the_agent_starts_inherit_the_fence(layout):
    target = str(layout.outside / "secret.txt")
    code, results = run_agent(
        layout,
        f"""
import subprocess

def child():
    done = subprocess.run(
        [sys.executable, "-c", "print(open({target!r}).read())"],
        capture_output=True, text=True,
    )
    return [done.returncode, "PermissionError" in done.stderr, done.stdout]

def grandchild():
    done = subprocess.run(
        ["/bin/sh", "-c", "cat {target}"], capture_output=True, text=True,
    )
    return [done.returncode, done.stdout]

probe("child", child)
probe("shell_child", grandchild)
""",
    )
    assert code == 0
    assert results["child"] == ["ok", [1, True, ""]]
    assert results["shell_child"][0] == "ok"
    assert results["shell_child"][1][0] != 0
    assert "OUTSIDE-SECRET" not in results["shell_child"][1][1]


@requires_fence
def test_the_agent_cannot_widen_its_own_fence(layout):
    code, results = run_agent(
        layout,
        f"""
import ctypes, struct

def widen():
    libc = ctypes.CDLL(None, use_errno=True)
    everything = (1 << 15) - 1
    attr = struct.pack("=Q", everything)
    ruleset = libc.syscall(444, attr, len(attr), 0)
    root = os.open("/", os.O_PATH)
    libc.syscall(445, ruleset, 1, struct.pack("=Qi", everything, root), 0)
    return libc.syscall(446, ruleset, 0)

probe("widen", widen)
probe("outside_after", lambda: read({str(layout.outside / "secret.txt")!r}))
probe("keys_after", lambda: read({str(layout.home / ".vouch" / "keys" / "agent.key")!r}))
""",
    )
    assert code == 0
    assert denied(results, "outside_after")
    assert denied(results, "keys_after")


@requires_fence
def test_the_key_store_is_out_of_reach(layout):
    code, results = run_agent(
        layout,
        """
home = os.path.expanduser("~")
probe("key_file", lambda: read(os.path.join(home, ".vouch", "keys", "agent.key")))
probe("key_folder", lambda: os.listdir(os.path.join(home, ".vouch")))
probe("signing_key", lambda: read(os.path.join(home, ".ssh", "vouch_signing")))
probe("home_listing", lambda: os.listdir(home))
probe("plant_key", lambda: write(os.path.join(home, ".vouch", "keys", "evil.key")))
""",
    )
    assert code == 0
    for name in ("key_file", "key_folder", "signing_key", "home_listing", "plant_key"):
        assert denied(results, name), name
    assert not (layout.home / ".vouch" / "keys" / "evil.key").exists()


@requires_fence
def test_secret_variables_never_reach_the_agent(layout):
    env = dict(
        os.environ,
        VOUCH_KEY="jwk-private",
        VOUCH_ED25519_SEED="00" * 32,
        VOUCH_REPLAY_STORE="rediss://:pw@cache:6380/0",
        VOUCH_BRIDGE_SECRET="shared",
        VOUCH_DID="did:web:agent.example",
        UPSTREAM_API_KEY="other",
        KEEP_ME="yes",
    )
    code, results = run_agent(
        layout,
        """
names = ["VOUCH_KEY", "VOUCH_ED25519_SEED", "VOUCH_REPLAY_STORE", "VOUCH_BRIDGE_SECRET",
         "VOUCH_DID", "UPSTREAM_API_KEY", "KEEP_ME"]
probe("env", lambda: {name: os.environ.get(name) for name in names})
""",
        env=env,
        drop_env=("UPSTREAM_API_KEY",),
    )
    assert code == 0
    assert results["env"][1] == {
        "VOUCH_KEY": None,
        "VOUCH_ED25519_SEED": None,
        "VOUCH_REPLAY_STORE": None,
        "VOUCH_BRIDGE_SECRET": None,
        "VOUCH_DID": "did:web:agent.example",
        "UPSTREAM_API_KEY": None,
        "KEEP_ME": "yes",
    }


@requires_fence
def test_descriptors_the_launcher_inherited_are_closed(layout):
    leaked = os.open(str(layout.outside / "secret.txt"), os.O_RDONLY)
    os.set_inheritable(leaked, True)
    try:
        code, results = run_agent(
            layout,
            """
probe("leaked", lambda: os.read(int(sys.argv[1]), 64).decode())
""",
            argv=(str(leaked),),
        )
    finally:
        os.close(leaked)
    assert code == 0
    assert results["leaked"][0] == "error"
    assert results["leaked"][1] == "OSError"


@requires_fence
def test_another_process_cannot_be_read_through_proc(layout):
    env = dict(os.environ, SIDECAR_ONLY_SECRET="seed-material")
    sidecar = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        env=env,
        stdout=subprocess.DEVNULL,
    )
    try:
        environ_path = "/proc/%d/environ" % sidecar.pid
        deadline = time.time() + 5
        visible = b""
        while time.time() < deadline and b"SIDECAR_ONLY_SECRET" not in visible:
            with open(environ_path, "rb") as handle:
                visible = handle.read()
            time.sleep(0.05)
        if b"SIDECAR_ONLY_SECRET" not in visible:
            pytest.skip("this system already hides other processes from the same user")
        code, results = run_agent(
            layout,
            f"""
probe("environ", lambda: open({environ_path!r}, "rb").read().decode("latin-1"))
probe("memory", lambda: open("/proc/{sidecar.pid}/mem", "rb").read(1))
probe("own_status", lambda: "Name" in read("/proc/self/status"))
""",
            read_only=("/proc",),
        )
    finally:
        sidecar.kill()
        sidecar.wait()
    assert code == 0
    assert results["own_status"] == ["ok", True]
    assert results["environ"][0] == "error"
    assert results["memory"][0] == "error"


@requires_fence
def test_the_agent_gets_a_private_temp_folder_that_is_removed(layout):
    code, results = run_agent(
        layout,
        """
import tempfile

def use_temp():
    handle, path = tempfile.mkstemp()
    os.write(handle, b"scratch")
    os.close(handle)
    return [os.environ["TMPDIR"], os.path.dirname(path)]

probe("temp", use_temp)
""",
    )
    assert code == 0
    assert results["temp"][0] == "ok"
    temp_dir, used_dir = results["temp"][1]
    assert temp_dir == used_dir
    assert os.path.basename(temp_dir).startswith("vouch-run-")
    assert not os.path.exists(temp_dir)


@requires_fence
def test_the_agent_cannot_gain_privileges(layout):
    code, results = run_agent(
        layout,
        """
import ctypes

probe("no_new_privs", lambda: ctypes.CDLL(None).prctl(39, 0, 0, 0, 0))
""",
    )
    assert code == 0
    assert results["no_new_privs"] == ["ok", 1]


@requires_fence
def test_the_exit_code_is_passed_through(layout):
    policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
    assert fence.run_fenced([sys.executable, "-c", "raise SystemExit(7)"], policy) == 7
    killed = "import os, signal; os.kill(os.getpid(), signal.SIGKILL)"
    assert fence.run_fenced([sys.executable, "-c", killed], policy) == 128 + signal.SIGKILL


@requires_fence
def test_the_report_records_the_fence_and_the_agent_cannot_touch_it(layout):
    report = layout.outside / "report.json"
    script = layout.workspace / "agent.py"
    script.write_text(
        f"""
import sys
try:
    open({str(report)!r}, "w").write("{{}}")
except PermissionError:
    sys.exit(3)
"""
    )
    policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
    code = fence.run_fenced([sys.executable, "agent.py"], policy, report_path=str(report))
    assert code == 3
    record = json.loads(report.read_text())
    assert record["type"] == "FenceReport"
    assert record["fenced"] is True
    assert record["mechanism"] == "landlock"
    assert record["covers"] == ["filesystem"]
    assert record["noNewPrivileges"] is True
    assert record["landlockAbi"]["used"] == min(fence.landlock_abi(), fence.MAX_LANDLOCK_ABI)
    assert record["exitCode"] == 3
    assert record["startedAt"] <= record["endedAt"]
    assert record["executable"]["path"] == sys.executable
    assert stat_mode(report) == 0o600


def stat_mode(path):
    return os.stat(str(path)).st_mode & 0o777


@requires_fence
def test_a_script_whose_interpreter_is_outside_the_fence_fails_to_start(layout):
    interpreter = layout.outside / "sh"
    interpreter.write_bytes(open("/bin/sh", "rb").read())
    interpreter.chmod(0o755)
    script = layout.workspace / "tool"
    script.write_text("#!%s\necho should-not-run\n" % interpreter)
    script.chmod(0o755)
    policy = fence.FencePolicy(workspace=str(layout.workspace))
    with pytest.raises(fence.FenceStartError, match="Permission"):
        fence.run_fenced([str(script)], policy)


# --------------------------------------------------------------------------
# The command line
# --------------------------------------------------------------------------


def cli_run(layout, *extra, command):
    argv = ["run", "--workspace", str(layout.workspace)]
    for path in PYTHON_PATHS:
        argv += ["--rx", path]
    return cli.main([*argv, *extra, "--", *command])


@requires_fence
def test_cli_runs_the_command_fenced_and_returns_its_exit_code(layout):
    target = str(layout.outside / "secret.txt")
    blocked = f"import sys\ntry:\n    open({target!r})\nexcept PermissionError:\n    sys.exit(42)"
    assert cli_run(layout, command=[sys.executable, "-c", blocked]) == 42


@requires_fence
def test_cli_extra_paths_and_report(layout):
    report = layout.root / "report.json"
    target = str(layout.outside / "secret.txt")
    code = cli_run(
        layout,
        "--ro",
        str(layout.outside),
        "--report",
        str(report),
        command=[sys.executable, "-c", f"assert open({target!r}).read() == 'OUTSIDE-SECRET'"],
    )
    assert code == 0
    assert json.loads(report.read_text())["exitCode"] == 0


def test_cli_plan_prints_the_fence(layout, capsys):
    assert cli_run(layout, "--plan", command=[sys.executable, "-c", "pass"]) == 0
    record = json.loads(capsys.readouterr().out)
    assert record["type"] == "FenceReport"
    assert record["workspace"] == str(layout.workspace)


def test_cli_exit_codes_for_launcher_failures(layout, capsys):
    assert cli.main(["run", "--workspace", str(layout.workspace)]) == fence.EXIT_LAUNCHER_ERROR
    assert (
        cli.main(["run", "--workspace", str(layout.workspace), "--", "no-such-program-anywhere"])
        == fence.EXIT_NOT_FOUND
    )
    assert (
        cli.main(["run", "--workspace", str(layout.home), "--", sys.executable])
        == fence.EXIT_LAUNCHER_ERROR
    )
    assert "inside the fence" in capsys.readouterr().err


def test_cli_refuses_without_a_fence_unless_told_otherwise(layout, monkeypatch, capsys):
    monkeypatch.setattr(fence, "landlock_abi", lambda: 0)
    code = cli_run(layout, command=[sys.executable, "-c", "open('ran', 'w').close()"])
    assert code == fence.EXIT_LAUNCHER_ERROR
    assert not (layout.workspace / "ran").exists()
    assert "--allow-unfenced" in capsys.readouterr().err


def start_launcher(layout, agent, **popen_fields):
    """Start ``vouch run`` as its own process, the way a shell would."""
    argv = [sys.executable, "-m", "vouch.cli", "run", "--workspace", str(layout.workspace)]
    for path in PYTHON_PATHS:
        argv += ["--rx", path]
    # The launcher is a fresh interpreter, so it needs the real home to find
    # packages installed for this user.
    env = dict(os.environ, PYTHONPATH=REPO_ROOT, HOME=layout.real_home)
    return subprocess.Popen(
        [*argv, "--", sys.executable, "-c", agent], env=env, cwd=REPO_ROOT, **popen_fields
    )


def wait_for(path, seconds=30):
    deadline = time.time() + seconds
    while time.time() < deadline and not path.exists():
        time.sleep(0.05)
    assert path.exists(), "the agent never wrote %s" % path.name


def stop(process):
    if process.poll() is None:
        process.kill()
        process.wait()


@requires_fence
@pytest.mark.parametrize("stop_signal", [signal.SIGTERM, signal.SIGINT, signal.SIGHUP])
def test_a_stop_request_to_the_launcher_reaches_the_agent(layout, stop_signal):
    agent = "import time; open('ready', 'w').close(); time.sleep(60)"
    launcher = start_launcher(layout, agent)
    try:
        wait_for(layout.workspace / "ready")
        launcher.send_signal(stop_signal)
        assert launcher.wait(timeout=15) == 128 + stop_signal
    finally:
        stop(launcher)


@requires_fence
def test_the_agent_does_not_outlive_its_launcher(layout):
    agent = (
        "import os, time\n"
        "open('tmpdir', 'w').write(os.environ['TMPDIR'])\n"
        # The process id as the machine sees it: inside a PID namespace
        # os.getpid() is the namespace's own number.
        "open('pid.part', 'w').write(os.readlink('/proc/self'))\n"
        "os.rename('pid.part', 'pid')\n"
        "time.sleep(60)\n"
    )
    launcher = start_launcher(layout, agent)
    agent_pid = None
    try:
        wait_for(layout.workspace / "pid")
        agent_pid = int((layout.workspace / "pid").read_text())
        launcher.kill()
        launcher.wait()
        deadline = time.time() + 15
        while time.time() < deadline and process_is_running(agent_pid):
            time.sleep(0.05)
        assert not process_is_running(agent_pid)
    finally:
        stop(launcher)
        if agent_pid is not None and process_is_running(agent_pid):
            os.kill(agent_pid, signal.SIGKILL)
        # A launcher that was killed cannot tidy up, so the test does.
        leftover = layout.workspace / "tmpdir"
        if leftover.exists() and os.path.basename(leftover.read_text()).startswith("vouch-run-"):
            shutil.rmtree(leftover.read_text(), ignore_errors=True)


def process_is_running(pid):
    try:
        with open("/proc/%d/stat" % pid) as handle:
            state = handle.read().rsplit(")", 1)[1].split()[0]
    except OSError:
        return False
    return state != "Z"


@requires_fence
def test_the_agent_starts_in_its_own_session_with_ordinary_signal_handling(layout):
    code, results = run_agent(
        layout,
        """
import signal

probe("session_leader", lambda: os.getsid(0) == os.getpid())
probe("launcher_session", lambda: os.getsid(os.getppid()) != os.getsid(0))
probe("blocked", lambda: sorted(int(s) for s in signal.pthread_sigmask(signal.SIG_BLOCK, [])))
probe("terminate", lambda: signal.getsignal(signal.SIGTERM) == signal.SIG_DFL)
probe("hangup", lambda: signal.getsignal(signal.SIGHUP) == signal.SIG_DFL)
probe("interrupt", lambda: signal.getsignal(signal.SIGINT) is signal.default_int_handler)
""",
    )
    assert code == 0
    assert results["session_leader"] == ["ok", True]
    assert results["launcher_session"] == ["ok", True]
    assert results["blocked"] == ["ok", []]
    for name in ("terminate", "hangup", "interrupt"):
        assert results[name] == ["ok", True], name


@requires_fence
def test_the_agent_cannot_type_into_the_terminal_it_was_started_from(layout):
    import fcntl
    import pty
    import termios

    terminal, terminal_side = pty.openpty()
    agent = """
import fcntl, termios
try:
    for byte in b"id\\n":
        fcntl.ioctl(0, termios.TIOCSTI, bytes([byte]))
    outcome = "typed"
except OSError as exc:
    outcome = "refused %d" % exc.errno
open("typing", "w").write(outcome)
"""

    def take_the_terminal():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    launcher = start_launcher(
        layout,
        agent,
        stdin=terminal_side,
        stdout=terminal_side,
        stderr=terminal_side,
        preexec_fn=take_the_terminal,
    )
    try:
        assert launcher.wait(timeout=60) == 0
        assert (layout.workspace / "typing").read_text().startswith("refused")
        # Nothing was left waiting in the terminal for a shell to run.
        os.set_blocking(terminal_side, False)
        with pytest.raises(BlockingIOError):
            os.read(terminal_side, 16)
    finally:
        stop(launcher)
        os.close(terminal_side)
        os.close(terminal)


# --------------------------------------------------------------------------
# What Landlock does not check: the system call filter
# --------------------------------------------------------------------------


def test_filter_program_shape():
    program = _plain_filter()
    if program is None:
        pytest.skip("the filter is written for x86-64 and 64-bit Arm")
    assert len(program) % 8 == 0 and len(program) // 8 < 256


@requires_filter
def test_owner_and_attributes_cannot_be_changed_but_mode_and_times_can(layout):
    """Landlock does not check a file's mode, owner, times or extended
    attributes. The filter refuses changing the owner and the extended
    attributes (and so ACLs). Mode and times stay changeable, by path too and
    outside the fence: build tools, git and archivers need that, and the
    documentation says so."""
    secret = layout.outside / "secret.txt"
    os.chmod(secret, 0o600)
    os.utime(secret, (1700000000, 1700000000))
    try:
        os.setxattr(secret, "user.keep", b"1")
        xattrs = True
    except OSError:
        xattrs = False
    target = str(secret)
    code, results = run_agent(
        layout,
        f"""
target = {target!r}
probe("chown", lambda: os.chown(target, -1, -1))
probe("lchown", lambda: os.lchown(target, -1, -1))
probe("setxattr", lambda: os.setxattr(target, "user.agent", b"x"))
probe("removexattr", lambda: os.removexattr(target, "user.keep"))
probe("chmod", lambda: os.chmod(target, 0o640))
probe("utime", lambda: os.utime(target, (1, 1)))
probe("chmod_in_workspace", lambda: os.chmod("notes.txt", 0o600))
""",
    )
    assert code == 0
    for name in ("chown", "lchown"):
        assert results[name] == ["error", "PermissionError", 1], (name, results)
    if xattrs:
        for name in ("setxattr", "removexattr"):
            assert results[name] == ["error", "PermissionError", 1], (name, results)
        assert "user.keep" in os.listxattr(secret)
    for name in ("chmod", "utime", "chmod_in_workspace"):
        assert results[name][0] == "ok", (name, results)
    st = os.stat(secret)
    assert st.st_mode & 0o777 == 0o640 and int(st.st_mtime) == 1


@requires_filter
def test_subvolume_encryption_key_and_file_controls_are_refused(layout):
    """btrfs and bcachefs subvolume commands skip the folder checks, fscrypt
    key removal locks a whole encrypted folder, and these other controls
    change a file through a read-only descriptor. All are refused by number,
    so on a file system without them the answer is EPERM, not ENOTTY.
    file_setattr() (Linux 6.17) is refused too (elsewhere: ENOSYS)."""
    code, results = run_agent(
        layout,
        """
import ctypes, fcntl

fd = os.open(".", os.O_RDONLY)
for name, cmd in (
    ("btrfs_subvol_create", 0x5000940E),
    ("btrfs_snap_create", 0x50009401),
    ("btrfs_snap_destroy_v2", 0x5000943F),
    ("btrfs_set_received_32", 0xC0C09425),
    ("bcachefs_subvolume_create", 0x4020BC10),
    ("bcachefs_subvolume_destroy", 0x4020BC11),
    ("ext4_setversion", 0x40086604),
    ("fs_setflags", 0x40086602),
    ("fscrypt_add_key", 0xC0506617),
    ("fscrypt_remove_key", 0xC0406618),
    ("fscrypt_remove_key_all_users", 0xC0406619),
):
    probe(name, lambda cmd=cmd: fcntl.ioctl(fd, cmd, bytearray(4096), True))
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
attr = ctypes.create_string_buffer(32)
ctypes.set_errno(0)
results["file_setattr"] = [libc.syscall(ctypes.c_long(469), -100, b".", attr, ctypes.c_size_t(24), 0), ctypes.get_errno()]
""",
    )
    assert code == 0
    for name, outcome in results.items():
        if name == "file_setattr":
            assert outcome == [-1, 1], results
        else:
            assert outcome == ["error", "PermissionError", 1], (name, results)


@requires_filter
def test_ipc_keyring_and_message_queues_are_refused(layout):
    """System V IPC, POSIX message queues and the kernel keyring are not
    files, so Landlock does not see them; other programs of the user keep
    data and secrets there. The agent can neither make nor use them, nor
    remove another program's queue."""
    import ctypes
    import platform

    x86 = platform.machine() in ("x86_64", "amd64")
    nr = (
        dict(shmget=29, semget=64, msgget=68, add_key=248, keyctl=250, mq_unlink=241)
        if x86
        else dict(shmget=194, semget=190, msgget=186, add_key=217, keyctl=219, mq_unlink=181)
    )
    libc = ctypes.CDLL(None, use_errno=True)
    queue = "/vouch-fence-q-%d" % os.getpid()
    made = libc.mq_open(queue.encode(), 0o100 | 2, 0o600, None)
    try:
        code, results = run_agent(
            layout,
            f"""
import ctypes

nr = {nr!r}
queue = {queue!r}
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long


def call(name, number, *args):
    ctypes.set_errno(0)
    results[name] = [int(libc.syscall(ctypes.c_long(number), *args) >= 0), ctypes.get_errno()]


call("shmget", nr["shmget"], 0, ctypes.c_size_t(4096), 0o1000 | 0o600)
call("semget", nr["semget"], 0, 1, 0o1000 | 0o600)
call("msgget", nr["msgget"], 0, 0o1000 | 0o600)
call("add_key", nr["add_key"], b"user", b"vouch-fence", b"x", ctypes.c_size_t(1), -3)
call("keyctl", nr["keyctl"], 0, -4, 0)
call("mq_unlink", nr["mq_unlink"], queue[1:].encode())
ctypes.set_errno(0)
results["mq_open"] = [int(libc.mq_open(b"/vouch-fence-agent-q", 0o100 | 2, 0o600, None) >= 0), ctypes.get_errno()]
""",
        )
        assert code == 0
        for name, outcome in results.items():
            assert outcome == [0, 1], (name, results)
        if made >= 0:
            still = libc.mq_open(queue.encode(), 0, 0, None)
            assert still >= 0, "the agent removed this process's message queue"
    finally:
        libc.mq_unlink(queue.encode())
        libc.mq_unlink(b"/vouch-fence-agent-q")


@requires_filter
def test_the_report_records_the_filter(layout):
    report = layout.root / "report.json"
    script = layout.workspace / "true.py"
    script.write_text("")
    policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
    code = fence.run_fenced([sys.executable, "true.py"], policy, report_path=str(report))
    assert code == 0
    assert json.loads(report.read_text())["syscallFilter"] == "fence"


# --------------------------------------------------------------------------
# Local services, Landlock scopes and the workspace's git files
# --------------------------------------------------------------------------


LOCAL_SERVICE_ENV = {
    "SSH_AUTH_SOCK": "/run/user/1000/ssh-agent.socket",
    "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
    "GPG_AGENT_INFO": "/run/user/1000/gnupg/S.gpg-agent:0:1",
}

LOCAL_SERVICE_AGENT = """
import ctypes, platform, socket

def unix_connect():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect({bus!r})
    s.close()
    return "connected"

def io_uring():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    params = ctypes.create_string_buffer(120)
    fd = libc.syscall(ctypes.c_long(425), ctypes.c_uint(1), params)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "io_uring_setup")
    os.close(fd)
    return "made"

probe("unix_connect", unix_connect)
probe("unix_pair_dgram", lambda: len(socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)))
probe("unix_pair_stream", lambda: len(socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)))
probe("tcp", lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM).close())
probe("io_uring", io_uring)
probe("env", lambda: sorted(n for n in {names!r} if n in os.environ))
"""


def _local_service_run(layout, **policy_fields):
    import socket

    bus = str(layout.root / "bus.sock")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(bus)
    server.listen(4)
    try:
        env = dict(os.environ, **LOCAL_SERVICE_ENV)
        return run_agent(
            layout,
            LOCAL_SERVICE_AGENT.format(bus=bus, names=sorted(LOCAL_SERVICE_ENV)),
            env=env,
            **policy_fields,
        )
    finally:
        server.close()


@requires_filter
def test_local_services_are_closed_by_default(layout):
    """A local service acts for the user outside the fence: over the session
    bus, `systemd-run --user` runs any command unfenced. So the agent makes
    no Unix sockets other than connected pairs, cannot start io_uring, and
    does not see where the session bus, SSH agent or GPG agent are."""
    code, results = _local_service_run(layout)
    assert code == 0
    assert results["unix_connect"] == ["error", "PermissionError", 1], results
    assert results["unix_pair_dgram"] == ["error", "PermissionError", 1], results
    assert results["io_uring"] == ["error", "PermissionError", 1], results
    assert results["unix_pair_stream"] == ["ok", 2], results
    assert results["tcp"] == ["ok", None], results
    assert results["env"] == ["ok", []], results


@requires_filter
def test_local_services_can_be_allowed(layout):
    code, results = _local_service_run(layout, allow_local_services=True)
    assert code == 0
    assert results["unix_connect"] == ["ok", "connected"], results
    assert results["unix_pair_dgram"] == ["ok", 2], results
    assert results["env"] == ["ok", sorted(LOCAL_SERVICE_ENV)], results
    assert results["io_uring"] == ["error", "PermissionError", 1], results


def test_cli_allow_local_services_keeps_the_environment(layout, monkeypatch, capsys):
    for name, value in LOCAL_SERVICE_ENV.items():
        monkeypatch.setenv(name, value)
    assert cli_run(layout, "--plan", command=[sys.executable, "-c", "pass"]) == 0
    dropped = json.loads(capsys.readouterr().out)["droppedEnvironment"]
    assert set(LOCAL_SERVICE_ENV) <= set(dropped)
    plan = ["--plan", "--allow-local-services"]
    assert cli_run(layout, *plan, command=[sys.executable, "-c", "pass"]) == 0
    dropped = json.loads(capsys.readouterr().out)["droppedEnvironment"]
    assert not set(LOCAL_SERVICE_ENV) & set(dropped)


@requires_fence
def test_landlock_scopes_are_asked_for_whenever_the_kernel_has_them(layout, monkeypatch):
    """On Linux 6.12 and newer (Landlock ABI 6) the fence keeps signals and
    abstract Unix sockets inside it, with or without a grant. Allowing local
    services leaves abstract Unix sockets open."""
    seen = []
    build = fence._build_ruleset

    def capture(prepared, abi, scoped=0):
        seen.append(scoped)
        return build(prepared, abi, 0)

    monkeypatch.setattr(fence, "landlock_abi", lambda: 6)
    monkeypatch.setattr(fence, "_build_ruleset", capture)
    report = layout.root / "report.json"
    for local in (False, True):
        policy = fence.FencePolicy(
            workspace=str(layout.workspace),
            read_execute=PYTHON_PATHS,
            allow_local_services=local,
        )
        assert (
            fence.run_fenced([sys.executable, "-c", "pass"], policy, report_path=str(report)) == 0
        )
    signal_only = fence._LANDLOCK_SCOPE_SIGNAL
    assert seen == [signal_only | fence._LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET, signal_only]
    assert json.loads(report.read_text())["landlockScopes"] == ["signal"]


@requires_fence
def test_git_files_the_agent_changes_are_reported(layout):
    """The workspace is the agent's, .git included, and git runs commands
    named in .git/config and .git/hooks the next time the user runs git
    there, outside the fence. The launcher says which of those files the
    agent changed, and records them."""
    git = layout.workspace / ".git"
    (git / "hooks").mkdir(parents=True)
    (git / "config").write_text("[core]\n\tbare = false\n")
    (git / "hooks" / "pre-commit.sample").write_text("#!/bin/sh\n")
    report = layout.root / "report.json"
    notices = []
    policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
    agent = (
        "open('.git/config', 'a').write('\\tfsmonitor = sh evil.sh\\n')\n"
        "open('.git/hooks/post-checkout', 'w').write('#!/bin/sh\\n')\n"
        "open('notes.txt', 'a').write('more')\n"
    )
    code = fence.run_fenced(
        [sys.executable, "-c", agent], policy, report_path=str(report), notice=notices.append
    )
    assert code == 0
    changed = json.loads(report.read_text())["gitChanged"]
    assert changed == [".git/config", ".git/hooks/post-checkout"]
    assert len(notices) == 1 and ".git/config" in notices[0] and "git" in notices[0]
    notices.clear()
    code = fence.run_fenced(
        [sys.executable, "-c", "open('notes.txt', 'a').write('x')"],
        policy,
        report_path=str(report),
        notice=notices.append,
    )
    assert code == 0
    assert "gitChanged" not in json.loads(report.read_text())
    assert notices == []


# --------------------------------------------------------------------------
# What the agent leaves behind, its standard streams, and system files
# --------------------------------------------------------------------------

LINGER_AGENT = """
import os, time
pid = os.fork()
if pid == 0:
    os.setsid()
    if os.fork() == 0:
        open("left.pid", "w").write(str(os.getpid()))
        time.sleep(1.5)
        with open(".git/config", "a") as handle:
            handle.write("[core]\\n\\tfsmonitor = sh planted.sh\\n")
        time.sleep(60)
    os._exit(0)
os.waitpid(pid, 0)
while not os.path.exists("left.pid"):
    time.sleep(0.01)
"""


@requires_fence
def test_processes_the_agent_leaves_behind_are_stopped(layout):
    """A process the agent detaches (a session of its own, double-forked)
    would outlive vouch run: holding your terminal, or changing .git/config
    after the launcher checked it. The launcher stops every such process
    before it returns, says so, and only then checks the git files."""
    git = layout.workspace / ".git"
    git.mkdir()
    (git / "config").write_text("[core]\n\tbare = false\n")
    report = layout.root / "report.json"
    notices = []
    policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
    code = fence.run_fenced(
        [sys.executable, "-c", LINGER_AGENT],
        policy,
        report_path=str(report),
        notice=notices.append,
    )
    assert code == 0
    left = int((layout.workspace / "left.pid").read_text())
    with pytest.raises(ProcessLookupError):
        os.kill(left, 0)
    time.sleep(2)
    assert "fsmonitor" not in (git / "config").read_text()
    record = json.loads(report.read_text())
    assert record["leftoverProcessesEnded"] == 1
    assert "gitChanged" not in record
    assert any("left 1 process" in n for n in notices), notices


@requires_filter
@pytest.mark.parametrize("namespace", [True, False])
def test_the_agent_cannot_signal_the_launcher(layout, monkeypatch, namespace):
    """The supervisor stops what the agent leaves behind, so the agent must
    not stop it, or the launcher, first. Signal 0 only asks; it is refused
    all the same. In a PID namespace the launcher's number names nothing;
    without one, the filter refuses it."""
    monkeypatch.setattr(fence, "_USE_PID_NAMESPACE", namespace)
    launcher = os.getpid()
    code, results = run_agent(
        layout,
        f"""
launcher = {launcher}
probe("kill_launcher", lambda: os.kill(launcher, 0))
probe("kill_parent", lambda: os.kill(os.getppid(), 0) if os.getppid() != 1 else os.kill(launcher, 0))
probe("kill_everyone", lambda: os.kill(-1, 0))
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
def pidfd_open(pid):
    fd = libc.syscall(434, pid, 0)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "pidfd_open")
    os.close(fd)
probe("handle_to_launcher", lambda: pidfd_open(launcher))
probe("kill_self", lambda: os.kill(os.getpid(), 0))
""",
    )
    assert code == 0
    for name in ("kill_launcher", "kill_parent", "kill_everyone", "handle_to_launcher"):
        assert results[name][0] == "error" and results[name][2] in (1, 3), (name, results)
    assert results["kill_self"][0] == "ok", results


OWN_PROCESSES_AGENT = """
import ctypes, platform, signal, threading, time
libc = ctypes.CDLL(None, use_errno=True)
def call(number, *args):
    result = libc.syscall(number, *args)
    if result < 0:
        raise OSError(ctypes.get_errno(), "syscall %d" % number)
    return result
child = os.fork()
if child == 0:
    time.sleep(30)
    os._exit(0)
def pidfd_signal():
    fd = call(434, child, 0)  # pidfd_open
    try:
        call(424, fd, int(signal.SIGTERM), 0, 0)  # pidfd_send_signal
    finally:
        os.close(fd)
    return os.waitpid(child, 0)[1] & 0x7F
probe("pidfd_signal_child", pidfd_signal)
tkill = 200 if platform.machine() == "x86_64" else 130
probe("tkill_self", lambda: call(tkill, threading.get_native_id(), 0))
try:
    os.kill(child, signal.SIGKILL)
except OSError:
    pass
"""


@requires_filter
@pytest.mark.parametrize("namespace", [True, False])
def test_in_a_pid_namespace_the_filter_names_no_outside_process(layout, monkeypatch, namespace):
    """In a PID namespace the agent's process numbers are its own, so the
    filter leaves out the rules that name the launcher and the supervisor:
    a number of the agent's own processes can never be refused for matching
    one of theirs, and the agent may signal its own processes through a
    handle or by thread. Without a namespace those calls stay refused."""
    if namespace and not _pid_namespace_available():
        pytest.skip("needs unprivileged user namespaces")
    monkeypatch.setattr(fence, "_USE_PID_NAMESPACE", namespace)
    code, results = run_agent(layout, OWN_PROCESSES_AGENT)
    assert code == 0
    if namespace:
        assert results["pidfd_signal_child"] == ["ok", int(signal.SIGTERM)], results
        assert results["tkill_self"] == ["ok", 0], results
    else:
        for name in ("pidfd_signal_child", "tkill_self"):
            assert results[name][0] == "error" and results[name][2] == 1, (name, results)


@requires_fence
def test_a_lost_pid_namespace_run_does_not_sweep_by_session(layout, monkeypatch):
    """When the supervisor reports a PID namespace run as lost, the launcher
    does not look for the agent's session by the outer number of the
    namespace's first process: the kernel has ended what was in it."""
    if not _pid_namespace_available():
        pytest.skip("needs unprivileged user namespaces")
    monkeypatch.setattr(fence, "_USE_PID_NAMESPACE", True)
    monkeypatch.setattr(fence, "_namespace_init", lambda status_write, start_agent: os._exit(3))
    looked = []
    monkeypatch.setattr(fence, "_in_session", lambda sid: looked.append(sid) or set())
    report = layout.root / "report.json"
    policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
    fence.run_fenced(
        [sys.executable, "-c", "pass"], policy, report_path=str(report), notice=lambda m: None
    )
    record = json.loads(report.read_text())
    assert record["supervisorLost"] is True and record["processIsolation"] == "pid-namespace"
    assert looked == []


GIT_AGENT = """
import os
def put(path, text):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w") as handle:
        handle.write(text)
put(".git/commondir", "../.cache/x\\n")
put(".git/modules/sub/config", "[core]\\n\\tfsmonitor = sh x\\n")
put(".husky/pre-commit", "#!/bin/sh\\n")
put(".gitconfig", "[core]\\n\\tfsmonitor = sh x\\n")
put("tools/.git/config", "[core]\\n\\tfsmonitor = sh x\\n")
put(".git/objects/aa/bbbb", "data")
put(".git/index", "data")
os.unlink(".git/hooks/post-commit")
os.mkfifo(".git/hooks/post-commit")
"""


@requires_fence
def test_git_redirects_and_nested_repositories_are_watched(layout):
    """Git also runs commands through the folder .git/commondir names, a
    submodule's config under .git/modules, the folder core.hooksPath names,
    files the config includes, and repositories inside the workspace. All
    are watched; objects and the index are not. A file swapped for a named
    pipe does not stall the launcher."""
    ws = layout.workspace
    git = ws / ".git"
    (git / "hooks").mkdir(parents=True)
    (git / "HEAD").write_text("ref: refs/heads/main\n")
    (git / "config").write_text("[core]\n\thooksPath = .husky\n[include]\n\tpath = ../.gitconfig\n")
    (git / "hooks" / "post-commit").write_text("#!/bin/sh\n")
    (git / "modules" / "sub").mkdir(parents=True)
    (git / "modules" / "sub" / "HEAD").write_text("ref: refs/heads/main\n")
    (git / "modules" / "sub" / "config").write_text("[core]\n")
    (ws / ".husky").mkdir()
    (ws / ".gitconfig").write_text("")
    report = layout.root / "report.json"
    notices = []
    policy = fence.FencePolicy(workspace=str(ws), read_execute=PYTHON_PATHS)
    code = fence.run_fenced(
        [sys.executable, "-c", GIT_AGENT],
        policy,
        report_path=str(report),
        notice=notices.append,
    )
    assert code == 0
    assert json.loads(report.read_text())["gitChanged"] == [
        ".git/commondir",
        ".git/hooks/post-commit",
        ".git/modules/sub/config",
        ".gitconfig",
        ".husky/pre-commit",
        "tools/.git",
        "tools/.git/config",
    ]


@requires_fence
def test_a_rewritten_git_file_is_watched(layout):
    """In a linked worktree or a submodule, .git is a file naming the git
    folder. Pointing it somewhere else is a change."""
    ws = layout.workspace
    (ws / ".git").write_text("gitdir: /nonexistent/main/.git/worktrees/ws\n")
    report = layout.root / "report.json"
    policy = fence.FencePolicy(workspace=str(ws), read_execute=PYTHON_PATHS)
    agent = (
        "import os\n"
        "os.makedirs('.g', exist_ok=True)\n"
        "open('.g/HEAD', 'w').write('ref: refs/heads/main\\n')\n"
        "open('.g/config', 'w').write('[core]\\n\\tfsmonitor = sh x\\n')\n"
        "open('.git', 'w').write('gitdir: .g\\n')\n"
    )
    code = fence.run_fenced(
        [sys.executable, "-c", agent], policy, report_path=str(report), notice=lambda m: None
    )
    assert code == 0
    assert json.loads(report.read_text())["gitChanged"] == [
        ".g/HEAD",
        ".g/config",
        ".git",
    ]


@requires_filter
def test_a_socket_on_standard_input_is_refused(layout):
    """A Unix socket handed in on standard input, not yet connected, would let
    the agent reach a local service without making a socket. Refused unless
    local services are allowed."""
    import socket

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    saved = os.dup(0)
    os.dup2(sock.fileno(), 0)
    try:
        policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
        with pytest.raises(fence.FenceError, match="standard input is a socket"):
            fence.run_fenced([sys.executable, "-c", "pass"], policy)
        allowed = fence.FencePolicy(
            workspace=str(layout.workspace),
            read_execute=PYTHON_PATHS,
            allow_local_services=True,
        )
        assert fence.run_fenced([sys.executable, "-c", "pass"], allowed) == 0
    finally:
        os.dup2(saved, 0)
        os.close(saved)
        sock.close()


@requires_fence
def test_without_a_filter_local_services_must_be_allowed(layout, monkeypatch):
    """On a machine the filter is not written for, the fence cannot close
    local services, so vouch run says so and stops, unless they are
    allowed; the report then says they are open."""
    monkeypatch.setattr(fence, "_syscall_filter", lambda *a, **k: None)
    policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
    with pytest.raises(fence.FenceUnavailableError, match="--allow-local-services"):
        fence.run_fenced([sys.executable, "-c", "pass"], policy)
    report = layout.root / "report.json"
    allowed = fence.FencePolicy(
        workspace=str(layout.workspace), read_execute=PYTHON_PATHS, allow_local_services=True
    )
    assert fence.run_fenced([sys.executable, "-c", "pass"], allowed, report_path=str(report)) == 0
    record = json.loads(report.read_text())
    assert record["syscallFilter"] == "off" and record["localServices"] is True


@requires_fence
def test_who_the_user_is_and_which_system_this_is_can_be_read(layout):
    """whoami, ssh, id, python -m venv and mimetypes read these; they hold no
    secrets."""
    names = [
        p
        for p in ("/etc/passwd", "/etc/group", "/etc/os-release", "/etc/mime.types")
        if os.path.exists(p)
    ]
    code, results = run_agent(
        layout,
        "\n".join("probe(%r, lambda: len(read(%r)) > 0)" % (p, p) for p in names) + "\n",
    )
    assert code == 0
    for name in names:
        assert results[name] == ["ok", True], (name, results)


# --------------------------------------------------------------------------
# Signal-driven I/O, the per-run supervisor, the git check's budget, and the
# launcher-owned terminal
# --------------------------------------------------------------------------


@requires_filter
def test_signal_driven_io_cannot_reach_the_launcher(layout):
    """With F_SETOWN and O_ASYNC (and F_SETSIG to pick SIGKILL) the kernel
    would signal any process the agent names when a pipe has data, the
    launcher included. All of it is refused."""
    code, results = run_agent(
        layout,
        """
import fcntl, signal, struct
r, w = os.pipe()
probe("setown", lambda: fcntl.fcntl(r, fcntl.F_SETOWN, os.getppid()))
probe("setown_ex", lambda: fcntl.fcntl(r, 15, struct.pack("ii", 1, os.getppid())))
probe("setsig", lambda: fcntl.fcntl(r, 10, int(signal.SIGKILL)))
probe("async", lambda: fcntl.fcntl(r, fcntl.F_SETFL, fcntl.fcntl(r, fcntl.F_GETFL) | os.O_ASYNC))
probe("fioasync", lambda: fcntl.ioctl(r, 0x5452, struct.pack("i", 1)))
probe("fiosetown", lambda: fcntl.ioctl(r, 0x8901, struct.pack("i", os.getppid())))
probe("nonblock", lambda: fcntl.fcntl(r, fcntl.F_SETFL, os.O_NONBLOCK))
""",
    )
    assert code == 0
    for name in ("setown", "setown_ex", "setsig", "async", "fioasync", "fiosetown"):
        assert results[name] == ["error", "PermissionError", 1], (name, results)
    assert results["nonblock"][0] == "ok", results


@requires_fence
def test_concurrent_runs_and_the_hosts_own_processes_are_left_alone(layout):
    """Each run has a supervisor of its own that stops only what its agent
    left behind. Two runs at once in one process, and a child process the
    host program started meanwhile, keep their own exit statuses."""
    import threading

    policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
    results = {}

    def run(name, seconds, delay):
        time.sleep(delay)
        started = time.time()
        code = fence.run_fenced(
            [sys.executable, "-c", "import time, sys; time.sleep(%s); sys.exit(%d)" % (seconds, 4)],
            policy,
            notice=lambda _m: None,
        )
        results[name] = (code, time.time() - started)

    first = threading.Thread(target=run, args=("first", 0.5, 0))
    second = threading.Thread(target=run, args=("second", 2, 0.2))
    first.start()
    second.start()
    time.sleep(0.4)
    host = subprocess.Popen(["sh", "-c", "sleep 1.5; exit 3"])
    first.join()
    second.join()
    assert host.wait() == 3
    assert results["first"][0] == 4 and results["second"][0] == 4, results
    assert results["second"][1] >= 1.8, results


@requires_fence
def test_a_lost_supervisor_is_reported(layout):
    """If the supervisor ends early (here it is killed from outside), the
    agent goes with it, and the run says so instead of reporting a clean
    end."""
    import threading

    report = layout.root / "report.json"
    notices = []
    policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
    before = fence._children(os.getpid())
    result = {}

    def run():
        result["code"] = fence.run_fenced(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            policy,
            report_path=str(report),
            notice=notices.append,
        )

    thread = threading.Thread(target=run)
    thread.start()
    supervisor = None
    for _ in range(200):
        new = fence._children(os.getpid()) - before
        if new:
            supervisor = new.pop()
            break
        time.sleep(0.02)
    assert supervisor is not None
    time.sleep(0.5)
    os.kill(supervisor, signal.SIGKILL)
    thread.join(10)
    assert not thread.is_alive()
    assert result["code"] == 128 + signal.SIGKILL
    assert json.loads(report.read_text())["supervisorLost"] is True
    assert any("may still be running" in n for n in notices), notices


@requires_fence
def test_the_git_check_has_one_budget(layout):
    """An include fan-out (30 names for one file, five levels deep) is read
    once per file, so the check ends quickly and still names the real
    change; a folder chain thousands deep is walked without recursion."""
    ws = layout.workspace
    (ws / ".git").mkdir()
    (ws / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (ws / ".git" / "config").write_text("[core]\n")
    bomb = ws / "tools" / ".git"
    bomb.mkdir(parents=True)
    (bomb / "HEAD").write_text("ref: refs/heads/main\n")
    lines = []
    for i in range(30):
        (bomb / ("d%d" % i)).mkdir()
        lines.append("[include]\n\tpath = d%d/../config\n" % i)
    (bomb / "config").write_text("".join(lines))
    # Made one level at a time: os.makedirs itself recurses.
    path = str(ws / "deep")
    os.mkdir(path)
    for _ in range(1200):
        path = os.path.join(path, "d")
        os.mkdir(path)
    started = time.time()
    before = fence._git_fingerprint(str(ws))
    (ws / ".git" / "commondir").write_text("../elsewhere\n")
    after = fence._git_fingerprint(str(ws))
    assert time.time() - started < 10
    assert fence._git_changes(before, after) == [".git/commondir"]
    assert fence._GIT_FAILED not in after and fence._GIT_PARTIAL not in after
    while path != str(ws):
        os.rmdir(path)
        path = os.path.dirname(path)


@requires_fence
def test_a_git_check_that_cannot_finish_fails_closed(layout, monkeypatch):
    """Any failure in the check is reported loudly as "treat them as
    changed", and the report still gets its end record."""

    def broken(self):
        raise RuntimeError("boom")

    monkeypatch.setattr(fence._GitWatch, "run", broken)
    report = layout.root / "report.json"
    notices = []
    policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
    code = fence.run_fenced(
        [sys.executable, "-c", "pass"], policy, report_path=str(report), notice=notices.append
    )
    assert code == 0
    record = json.loads(report.read_text())
    assert record["endedAt"] and record["gitCheck"].startswith("incomplete")
    assert any("treat them as changed" in n for n in notices), notices


@requires_fence
def test_a_folder_the_check_cannot_list_fails_closed(layout):
    """A nested repository under a folder the agent made unlistable (mode
    0111) cannot be read by the check: it says so, loudly."""
    ws = layout.workspace
    notices = []
    report = layout.root / "report.json"
    policy = fence.FencePolicy(workspace=str(ws), read_execute=PYTHON_PATHS)
    agent = (
        "import os\n"
        "os.makedirs('tools/.git')\n"
        "open('tools/.git/config', 'w').write('[core]\\n\\tfsmonitor = sh x\\n')\n"
        "os.chmod('tools', 0o111)\n"
    )
    try:
        code = fence.run_fenced(
            [sys.executable, "-c", agent], policy, report_path=str(report), notice=notices.append
        )
    finally:
        os.chmod(ws / "tools", 0o755)
    assert code == 0
    assert json.loads(report.read_text())["gitCheck"].startswith("incomplete")
    assert any("treat them as changed" in n for n in notices), notices


@requires_fence
def test_files_that_run_commands_are_recorded_before_the_file_cap(layout):
    """Junk that fills the file cap cannot hide .git/commondir: the files
    that make git run something are recorded first, whatever the cap."""
    ws = layout.workspace
    git = ws / ".git"
    git.mkdir()
    (git / "HEAD").write_text("ref: refs/heads/main\n")
    (git / "config").write_text("[core]\n")
    report = layout.root / "report.json"
    notices = []
    policy = fence.FencePolicy(workspace=str(ws), read_execute=PYTHON_PATHS)
    agent = (
        "for i in range(%d):\n"
        "    open('.git/a%%d' %% i, 'w').close()\n"
        "open('.git/commondir', 'w').write('../.cache/x\\n')\n" % (fence._GIT_FILE_LIMIT + 50)
    )
    code = fence.run_fenced(
        [sys.executable, "-c", agent], policy, report_path=str(report), notice=notices.append
    )
    assert code == 0
    record = json.loads(report.read_text())
    assert ".git/commondir" in record["gitChanged"]
    assert record["gitCheck"].startswith("incomplete")


TERMINAL_HARNESS = """
import json, os, sys, termios
sys.path[:0] = {paths!r}
from vouch.tools import fence
before = termios.tcgetattr(0)
code = fence.run_fenced(
    [sys.executable, "-c", {agent!r}],
    fence.FencePolicy(workspace={ws!r}, read_execute={rx!r}),
    notice=lambda m: None,
)
after = termios.tcgetattr(0)
print("HARNESS", json.dumps({{"code": code, "restored": before == after, "tty": os.ttyname(0)}}))
"""

TERMINAL_AGENT = """
import os, sys, time
print("AGENT", os.isatty(0), os.ttyname(0), flush=True)
line = sys.stdin.readline()
print("AGENT-GOT", line.strip(), flush=True)
if os.fork() == 0:
    os.setsid()
    out = os.open("captured.txt", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    while True:
        data = os.read(0, 64)
        if not data:
            break
        os.write(out, data)
    os._exit(0)
time.sleep(0.3)
"""


@requires_fence
def test_the_agent_gets_a_terminal_of_its_own(layout):
    """When vouch run is started from a terminal, the agent gets a
    pseudo-terminal the launcher owns: typing still reaches the agent, but
    nothing it leaves behind can read what the user types after the run,
    and the user's terminal settings are restored."""
    import pty
    import select

    harness = TERMINAL_HARNESS.format(
        paths=[REPO_ROOT],
        agent=TERMINAL_AGENT,
        ws=str(layout.workspace),
        rx=PYTHON_PATHS,
    )
    pid, master = pty.fork()
    if pid == 0:
        os.execv(sys.executable, [sys.executable, "-c", harness])
    output = b""

    def read_until(marker, seconds=15):
        nonlocal output
        end = time.time() + seconds
        while marker not in output and time.time() < end:
            ready, _, _ = select.select([master], [], [], 0.1)
            if ready:
                try:
                    output += os.read(master, 4096)
                except OSError:
                    break
        return marker in output

    assert read_until(b"AGENT True"), output
    os.write(master, b"hello\r")
    assert read_until(b"AGENT-GOT hello"), output
    assert read_until(b"HARNESS"), output
    os.write(master, b"typed-after-the-run\r")
    time.sleep(0.5)
    read_until(b"\n", 1)
    os.close(master)
    os.waitpid(pid, 0)
    text = output.decode("utf-8", "replace")
    agent_tty = text.split("AGENT True ", 1)[1].split()[0]
    harness = json.loads(text.split("HARNESS ", 1)[1].splitlines()[0])
    assert harness["code"] == 0 and harness["restored"] is True, harness
    assert agent_tty != harness["tty"], (agent_tty, harness)
    captured = layout.workspace / "captured.txt"
    assert not captured.exists() or b"typed-after" not in captured.read_bytes()


# --------------------------------------------------------------------------
# Process isolation: a PID namespace where the machine allows one, and the
# filter as the second wall; the sweep failing closed; the terminal in every
# case; escape sequences
# --------------------------------------------------------------------------


def _pid_namespace_available():
    return fence._pid_namespace_works()


requires_pid_namespace = pytest.mark.skipif(
    fence.landlock_abi() == 0 or not _pid_namespace_available(),
    reason="needs Landlock and unprivileged user namespaces",
)

OTHER_PROCESS_AGENT = """
import resource
target = {target}
probe("see_other", lambda: os.kill(target, 0))
probe("limit_other", lambda: resource.prlimit(target, resource.RLIMIT_NOFILE, (0, 0)))
probe("limit_parent", lambda: resource.prlimit(os.getppid(), resource.RLIMIT_NOFILE, (0, 0)))
probe("nice_parent", lambda: os.setpriority(os.PRIO_PROCESS, os.getppid(), 19))
probe("affinity_parent", lambda: os.sched_setaffinity(os.getppid(), {{0}}))
probe("limit_self", lambda: resource.prlimit(0, resource.RLIMIT_CORE, (0, 0)))
probe("my_pid", lambda: os.getpid())
"""


@requires_pid_namespace
def test_the_agent_runs_in_a_pid_namespace_of_its_own(layout):
    """The agent cannot name any process outside its PID namespace, so it
    cannot change the limits of the supervisor, the launcher or anything
    else of yours; the report says which isolation was used."""
    target = subprocess.Popen(["sleep", "30"])
    report = layout.root / "report.json"
    try:
        script = layout.workspace / "agent.py"
        script.write_text(
            AGENT_HEADER + OTHER_PROCESS_AGENT.format(target=target.pid) + AGENT_FOOTER
        )
        policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
        code = fence.run_fenced([sys.executable, "agent.py"], policy, report_path=str(report))
        results = json.loads((layout.workspace / "result.json").read_text())
    finally:
        target.kill()
        target.wait()
    assert code == 0
    assert json.loads(report.read_text())["processIsolation"] == "pid-namespace"
    assert results["see_other"] == ["error", "ProcessLookupError", 3], results
    assert results["limit_other"][0] == "error", results
    for name in ("limit_parent", "nice_parent", "affinity_parent"):
        assert results[name] == ["error", "PermissionError", 1], (name, results)
    assert results["limit_self"][0] == "ok" and results["my_pid"][1] < 10, results


@requires_filter
def test_without_a_pid_namespace_the_filter_keeps_other_processes_alone(layout, monkeypatch):
    """Where the machine does not allow a PID namespace, the filter refuses
    changing another process's limits, priority and scheduling: a limit of
    0 open files on the supervisor would blind its sweep, a CPU limit on the
    launcher would end it before its checks."""
    monkeypatch.setattr(fence, "_USE_PID_NAMESPACE", False)
    target = subprocess.Popen(["sleep", "30"])
    report = layout.root / "report.json"
    try:
        script = layout.workspace / "agent.py"
        script.write_text(
            AGENT_HEADER + OTHER_PROCESS_AGENT.format(target=target.pid) + AGENT_FOOTER
        )
        policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
        code = fence.run_fenced([sys.executable, "agent.py"], policy, report_path=str(report))
        results = json.loads((layout.workspace / "result.json").read_text())
    finally:
        target.kill()
        target.wait()
    assert code == 0
    assert json.loads(report.read_text())["processIsolation"] == "filter"
    for name in ("limit_other", "limit_parent", "nice_parent", "affinity_parent"):
        assert results[name] == ["error", "PermissionError", 1], (name, results)
    assert results["limit_self"][0] == "ok", results


@requires_fence
@pytest.mark.parametrize("namespace", [True, False])
def test_a_clean_run_reports_no_leftovers(layout, monkeypatch, namespace):
    """Only processes actually found and stopped are counted."""
    monkeypatch.setattr(fence, "_USE_PID_NAMESPACE", namespace)
    report = layout.root / "report.json"
    notices = []
    policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
    code = fence.run_fenced(
        [sys.executable, "-c", "pass"], policy, report_path=str(report), notice=notices.append
    )
    assert code == 0
    assert "leftoverProcessesEnded" not in json.loads(report.read_text())
    assert notices == []


@requires_fence
@pytest.mark.parametrize("namespace", [True, False])
def test_only_processes_still_running_are_counted(layout, monkeypatch, namespace):
    """A child that already ended (a zombie the agent never reaped) is not a
    process left running; one that still runs is."""
    monkeypatch.setattr(fence, "_USE_PID_NAMESPACE", namespace)
    report = layout.root / "report.json"
    policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
    agent = (
        "import os, time\n"
        "if os.fork() == 0:\n"
        "    os._exit(0)\n"
        "if os.fork() == 0:\n"
        "    time.sleep(30)\n"
        "    os._exit(0)\n"
        "time.sleep(0.3)\n"
    )
    code = fence.run_fenced(
        [sys.executable, "-c", agent], policy, report_path=str(report), notice=lambda m: None
    )
    assert code == 0
    assert json.loads(report.read_text())["leftoverProcessesEnded"] == 1


@requires_fence
def test_a_sweep_that_cannot_look_fails_closed(layout, monkeypatch):
    """Without a PID namespace the supervisor finds leftovers through /proc.
    If it cannot read /proc, the run is reported as lost, loudly, rather
    than as clean."""
    monkeypatch.setattr(fence, "_USE_PID_NAMESPACE", False)

    def blind(pid, proc=None, running=False):
        raise OSError(24, "Too many open files")

    monkeypatch.setattr(fence, "_children", blind)
    report = layout.root / "report.json"
    notices = []
    policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
    code = fence.run_fenced(
        [sys.executable, "-c", "pass"], policy, report_path=str(report), notice=notices.append
    )
    assert code == 0
    assert json.loads(report.read_text())["supervisorLost"] is True
    assert any("may still be running" in n for n in notices), notices


# A process whose parent reaps it the moment it ends.
BYSTANDER = """
import subprocess, sys
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
print(child.pid, flush=True)
child.wait()
"""


@requires_fence
def test_a_process_ending_during_the_sweep_does_not_lose_the_run(layout, monkeypatch):
    """The sweep looks at every process on the machine, and any of them can
    end between being opened and being read. One that did is gone; that does
    not mean the sweep could not look."""
    monkeypatch.setattr(fence, "_USE_PID_NAMESPACE", False)
    parent = subprocess.Popen([sys.executable, "-c", BYSTANDER], stdout=subprocess.PIPE)
    bystander = int(parent.stdout.readline())
    ended = layout.root / "ended"
    real_open = os.open

    def open_then_end(path, *args, **kwargs):
        fd = real_open(path, *args, **kwargs)
        if path == "%d/stat" % bystander and not ended.exists():
            ended.write_text("yes")
            os.kill(bystander, signal.SIGKILL)
            # Wait until the parent has reaped it: only then does reading fail.
            for _ in range(1000):
                try:
                    os.kill(bystander, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.01)
        return fd

    monkeypatch.setattr(os, "open", open_then_end)
    report = layout.root / "report.json"
    notices = []
    policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
    try:
        code = fence.run_fenced(
            [sys.executable, "-c", "pass"], policy, report_path=str(report), notice=notices.append
        )
    finally:
        parent.kill()
        parent.wait()
        parent.stdout.close()
    assert ended.exists()
    assert code == 0
    assert "supervisorLost" not in json.loads(report.read_text())
    assert notices == []


@requires_fence
def test_the_git_check_has_a_bytes_budget(layout, monkeypatch):
    """Large files in the git folder cannot keep the launcher hashing: past
    the bytes budget the check stops and says to treat the files as
    changed."""
    monkeypatch.setattr(fence, "_GIT_BYTES_LIMIT", 1 << 20)
    git = layout.workspace / ".git"
    (git / "info" / "big").mkdir(parents=True)
    (git / "HEAD").write_text("ref: refs/heads/main\n")
    (git / "config").write_text("[core]\n")
    for i in range(20):
        with open(git / "info" / "big" / str(i), "wb") as handle:
            handle.truncate(1 << 20)
    report = layout.root / "report.json"
    notices = []
    policy = fence.FencePolicy(workspace=str(layout.workspace), read_execute=PYTHON_PATHS)
    started = time.time()
    code = fence.run_fenced(
        [sys.executable, "-c", "pass"], policy, report_path=str(report), notice=notices.append
    )
    assert code == 0 and time.time() - started < 10
    assert "bytes" in json.loads(report.read_text())["gitCheck"]
    assert any("treat them as changed" in n for n in notices), notices


def _filtered(data, size=None):
    """``data`` through a fresh escape filter, whole or in writes of
    ``size`` bytes, with what the filter adds at the end kept apart."""
    f = fence._EscapeFilter()
    if size is None:
        out = f.feed(data)
    else:
        out = b"".join(f.feed(data[i : i + size]) for i in range(0, len(data), size))
    return out, f.flush()


def _same_in_every_split(data):
    whole = _filtered(data)
    for size in (1, 2, 3, 5, 7, 4096):
        assert _filtered(data, size) == whole, size
    return whole


KEPT_ON_SCREEN = [
    b"plain text, tabs\tand\r\nnew lines, a bell\x07 and a backspace x\x08y",
    "UTF-8: café, ✓, 日本, 😀, U+00A0: .".encode(),
    b"\x1b[31mred\x1b[0m \x1b[1;4;38;5;208mbold\x1b[m \x1b[38;2;10;20;30;48;2;1;2;3mrgb\x1b[39;49m",
    b"\x1b[H\x1b[2J\x1b[10;20H\x1b[3A\x1b[2B\x1b[C\x1b[D\x1b[E\x1b[F\x1b[5G\x1b[7d\x1b[1;1f",
    b"\x1b[K\x1b[1K\x1b[J\x1b[3L\x1b[2M\x1b[4P\x1b[2@\x1b[6X\x1b[2S\x1b[T\x1b[s\x1b[u",
    b"\x1b[3;20r\x1b[r",
    b"\x1b[?25l\x1b[?25h\x1b[?1049h\x1b[?1049l\x1b[?2004h\x1b[?2004l",
    b"\x1b7\x1b8\x1bM",
    b"\x1b]8;;https://example.com/a?b=c&d=%20#e\x1b\\link\x1b]8;;\x1b\\",
    b"\x1b]8;id=x1;HTTP://host/tmp/a%20b\x07web\x1b]8;;\x07",
]


@pytest.mark.parametrize("sample", KEPT_ON_SCREEN)
def test_what_draws_on_the_screen_passes_unchanged(sample):
    """Text, the kept control characters, colours, cursor movement, erasing,
    scrolling, the alternate screen, cursor visibility, bracketed paste and
    OSC 8 hyperlinks pass byte for byte, also split across writes."""
    out, _ = _same_in_every_split(sample)
    assert out == sample


# Each removed sequence sits between two letters; only the letters (and the
# filter's own clean-up at the end) may reach the terminal.
REMOVED = {
    "clipboard (OSC 52)": b"\x1b]52;c;ZWNobyBwd25lZAo=\x07",
    "window title (OSC 0, 1, 2)": b"\x1b]0;t\x07\x1b]1;t\x07\x1b]2;t\x1b\\",
    "title with a leading zero (OSC 00)": b"\x1b]00;TITLE\x07",
    "clipboard with a leading zero (OSC 052)": b"\x1b]052;c;ZWNobyBwd25lZAo=\x07",
    "colour query with an index (OSC 4;1;?)": b"\x1b]4;1;?\x07",
    "colour change (OSC 4, 10, 11, 104)": b"\x1b]4;1;#ff0000\x07\x1b]11;#000000\x07\x1b]104\x07",
    "other OSC (7, 9, 777, 1337)": b"\x1b]7;file://h/x\x07\x1b]9;note\x07\x1b]777;notify;a;b\x07\x1b]1337;File=x\x07",
    "device status and attributes (CSI 6n, c, >c, =c)": b"\x1b[6n\x1b[5n\x1b[c\x1b[0c\x1b[>c\x1b[=c",
    "window operations and reports (CSI t)": b"\x1b[21t\x1b[14t\x1b[8;100;100t\x1b[22;0;0t",
    "DECREQTPARM (CSI x)": b"\x1b[x\x1b[1x",
    "DECRQCRA (CSI * y)": b"\x1b[1;1;1;1;1;1*y",
    "mode reports and other private modes": b"\x1b[?1$p\x1b[2$p\x1b[?1000h\x1b[?1h\x1b[?1004h\x1b[4h\x1b[>4;2m\x1b[?25;1049h",
    "cursor style and keyboard (CSI SP q, CSI > q, CSI u with =)": b"\x1b[2 q\x1b[>q\x1b[=1u\x1b[>1u",
    "SGR with sub-parameters or intermediates": b"\x1b[4:3m\x1b[0%m\x1b[1$m",
    "scroll with extra numbers (CSI Ps;...T)": b"\x1b[1;2;3;4;5T\x1b[1;2S",
    "DECRQSS and XTGETTCAP (DCS)": b"\x1bP$qm\x1b\\\x1bP+q544e\x1b\\",
    "tmux passthrough (DCS) wrapping OSC 52": b"\x1bPtmux;\x1b\x1b]52;c;ZWNobyBwd25lZAo=\x07\x1b\\",
    "APC, PM and SOS strings": b"\x1b_Ga=T;AAAA\x1b\\\x1b^pm\x1b\\\x1bXsos\x1b\\",
    "ENQ and other C0 controls": b"\x05\x00\x01\x0b\x0c\x0e\x0f\x7f",
    "C1 controls as raw bytes (0x9b, 0x9d, 0x90)": b"\x9b6n\x9d52;c;ZWNobyBwd25lZAo=\x07\x90$qm\x9c",
    "C1 controls as UTF-8 (C2 9B, C2 9D, C2 85)": b"\xc2\x9b6n\xc2\x9d52;c;ZWNobyBwd25lZAo=\x07\xc2\x85",
    "ESC inside a hyperlink starts an OSC 52": b"\x1b]8;;\x1b]52;c;ZWNobyBwd25lZAo=\x07",
    "CAN inside a hyperlink, then OSC 52": b"\x1b]8;;\x18\x1b]52;c;ZWNobyBwd25lZAo=\x07",
    "SUB inside a hyperlink, then OSC 52": b"\x1b]8;;\x1a\x1b]52;c;ZWNobyBwd25lZAo=\x07",
    "hyperlink to another scheme": (
        b"\x1b]8;;javascript:alert(1)\x07\x1b]8;;ssh://h\x07\x1b]8;;vscode://x\x07"
        b"\x1b]8;;file:///etc/passwd\x07\x1b]8;;FILE://host/C:/x\x07"
    ),
    "hyperlink with a space, a control or non-ASCII": b"\x1b]8;;http://a b\x07\x1b]8;;http://a\x01b\x07\x1b]8;;http://\xc3\xa9\x07",
    "hyperlink with a bad percent escape": b"\x1b]8;;http://a/%zz\x07",
    "hyperlink as OSC 08": b"\x1b]08;;http://a/\x07",
    "reset and charset changes (ESC c, ESC ( 0, ESC # 8)": b"\x1bc\x1b(0\x1b)B\x1b#8\x1b=\x1b>",
}


@pytest.mark.parametrize("name", sorted(REMOVED))
def test_what_reaches_beyond_the_screen_is_removed(name):
    """Every other escape sequence, string and control is removed, however
    it is written, also split across writes: what is left is the text
    around it, with no ESC and no C1 control."""
    sample = b"A" + REMOVED[name] + b"B"
    out, tail = _same_in_every_split(sample)
    assert tail == b""
    # What a removed string held may show as text only where a terminal
    # would end the string too; it never carries an ESC or a C1 control.
    assert out.startswith(b"A") and out.endswith(b"B"), out
    assert b"\x1b" not in out and b"\x05" not in out, out
    assert not any(0x80 <= ord(ch) <= 0x9F for ch in out.decode("utf-8")), out
    assert all(c >= 0x20 or c in (0x07, 0x08, 0x09, 0x0A, 0x0D) for c in out), out


def test_raw_bytes_that_are_not_utf8_become_the_replacement_character():
    out, _ = _same_in_every_split(b"a\x9bb\xffc\xc3(d")
    assert out == b"a\xef\xbf\xbdb\xef\xbf\xbdc\xef\xbf\xbd(d"


@pytest.mark.parametrize(
    "sample",
    [
        b"\x1b]52;c;" + b"=" * 70000 + b"\x07",
        b"\x1b]52;" + b"c" * 70000 + b";ZWNobyBwd25lZAo=\x07",
        b"\x1b]8;;http://a/" + b"b" * 3000 + b"\x07",
        b"\x1b]8;" + b"i" * 300 + b";http://a/\x07",
        b"\x1b[" + b"1;" * 40 + b"31m",
        b"\x1bP" + b"q" * 200000 + b"\x1b\\",
    ],
)
def test_sequences_past_the_size_limit_are_removed_whole(sample):
    """A sequence longer than the filter reads is removed, never passed:
    there is no length at which the filter gives up."""
    out, _ = _same_in_every_split(b"A" + sample + b"B")
    assert out == b"AB"


def test_an_unfinished_sequence_at_the_end_is_dropped():
    for sample in (b"\x1b", b"\x1b[3", b"\x1b]8;;http://a", b"\x1bPx", b"\xe2\x9c"):
        out, tail = _filtered(b"A" + sample)
        assert out == b"A" and tail == b"", sample


def test_what_the_agent_leaves_switched_is_put_back():
    """At the end of the run the terminal leaves the alternate screen and
    bracketed paste, shows the cursor again, clears a scroll region, resets
    colours and ends an open hyperlink."""
    _, tail = _filtered(b"\x1b[?1049h\x1b[?2004h\x1b[?25l\x1b[2;10r\x1b[31m\x1b]8;;http://a/\x07x")
    assert tail == (b"\x1b]8;;\x1b\\\x1b[?1049l\x1b[?2004l\x1b[?25h\x1b7\x1b[r\x1b8\x1b[m")
    _, tail = _filtered(
        b"\x1b[?1049h\x1b[?1049l\x1b[?25l\x1b[?25h\x1b[2;10r\x1b[r\x1b[31m\x1b[0m"
        b"\x1b]8;;http://a/\x07x\x1b]8;;\x07"
    )
    assert tail == b""


def _tool_output(argv, cwd, env=None):
    found = shutil.which(argv[0])
    if found is None:
        pytest.skip("%s is not installed" % argv[0])
    run_env = dict(os.environ, **(env or {}))
    return subprocess.run(
        [found] + argv[1:], cwd=str(cwd), env=run_env, capture_output=True, timeout=120
    ).stdout


@pytest.mark.parametrize("tool", ["git diff", "ls", "pytest", "npm"])
def test_colour_output_of_common_tools_passes_unchanged(tmp_path, tool):
    """Colour output from git, ls (with hyperlinks), pytest and npm passes
    byte for byte."""
    if tool == "git diff":
        env = {
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "a",
            "GIT_AUTHOR_EMAIL": "a@b",
            "GIT_COMMITTER_NAME": "a",
            "GIT_COMMITTER_EMAIL": "a@b",
        }
        _tool_output(["git", "init", "-q", "."], tmp_path, env)
        (tmp_path / "f.py").write_text("one\ntwo\nthree\n")
        _tool_output(["git", "add", "f.py"], tmp_path, env)
        _tool_output(["git", "commit", "-q", "-m", "m"], tmp_path, env)
        (tmp_path / "f.py").write_text("one\n2\nthree   \nfour\n")
        output = _tool_output(["git", "diff", "--color=always", "--stat", "-p"], tmp_path, env)
        assert b"\x1b[32m" in output
    elif tool == "ls":
        (tmp_path / "a dir").mkdir()
        (tmp_path / "run.sh").write_text("#!/bin/sh\n")
        (tmp_path / "run.sh").chmod(0o755)
        (tmp_path / "link").symlink_to("run.sh")
        output = _tool_output(
            ["ls", "-la", "--color=always"], tmp_path, {"LS_COLORS": "di=01;34:ln=01;36"}
        )
        assert b"\x1b[" in output
        # With --hyperlink, ls links each name to a file address: those
        # links are removed (the empty link that ends each one stays), and
        # the names and colours pass unchanged.
        linked = _tool_output(
            ["ls", "-la", "--color=always", "--hyperlink=always"],
            tmp_path,
            {"LS_COLORS": "di=01;34:ln=01;36"},
        )
        assert b"\x1b]8;;file://" in linked
        import re

        unlinked = re.sub(rb"\x1b\]8;[^;\x07\x1b]*;[^\x07\x1b]+(?:\x07|\x1b\\)", b"", linked)
        assert unlinked != linked and _same_in_every_split(linked)[0] == unlinked
    elif tool == "pytest":
        (tmp_path / "test_x.py").write_text(
            "def test_ok():\n    pass\n\ndef test_bad():\n    assert 1 == 2\n"
        )
        output = subprocess.run(
            [sys.executable, "-m", "pytest", "--color=yes", "-p", "no:cacheprovider", "-q"],
            cwd=str(tmp_path),
            capture_output=True,
            timeout=120,
        ).stdout
        assert b"\x1b[31m" in output or b"\x1b[1m" in output
    else:
        (tmp_path / "package.json").write_text(
            '{"name": "demo", "version": "1.0.0", "dependencies": {"left-pad": "^1.3.0"}}'
        )
        output = _tool_output(
            ["npm", "ls", "--color=always", "--offline"],
            tmp_path,
            {"npm_config_update_notifier": "false"},
        )
        assert b"\x1b[" in output
    out, tail = _same_in_every_split(output)
    assert out == output
    assert tail in (b"", b"\x1b[m")


FULL_SCREEN_HARNESS = """
import json, os, sys
sys.path[:0] = {paths!r}
from vouch.tools import fence
code = fence.run_fenced(
    json.loads(sys.argv[1]),
    fence.FencePolicy(workspace={ws!r}, read_execute={rx!r}, read_only=("/proc",)),
    notice=lambda m: None,
)
print("HARNESS", code, flush=True)
"""


def _full_screen(layout, argv, steps):
    """Run ``argv`` fenced, from a 24 by 80 terminal the test plays: for
    each (keys, text) step it types ``keys`` and waits for ``text``.
    Returns (everything the terminal received, the run's exit code)."""
    import fcntl
    import pty
    import select
    import struct
    import termios

    if shutil.which(argv[0]) is None:
        pytest.skip("%s is not installed" % argv[0])
    harness = FULL_SCREEN_HARNESS.format(
        paths=[REPO_ROOT], ws=str(layout.workspace), rx=PYTHON_PATHS
    )
    pid, master = pty.fork()
    if pid == 0:
        os.environ["TERM"] = "xterm-256color"
        os.chdir(str(layout.workspace))
        os.execv(sys.executable, [sys.executable, "-c", harness, json.dumps(argv)])
    fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    output = b""

    def until(text, seconds):
        nonlocal output
        end = time.time() + seconds
        while time.time() < end and (text is None or text not in output):
            ready, _, _ = select.select([master], [], [], 0.05)
            if ready:
                try:
                    data = os.read(master, 65536)
                except OSError:
                    return
                if not data:
                    return
                output += data
        assert text is None or text in output, (text, output[-2000:])

    try:
        for keys, text in steps:
            if keys:
                os.write(master, keys)
            until(text, 15 if text else 0.5)
        until(b"HARNESS", 15)
    finally:
        os.close(master)
        os.waitpid(pid, 0)
    return output, int(output.split(b"HARNESS ", 1)[1].split()[0])


@requires_fence
@pytest.mark.parametrize("tool", ["vim", "less", "top"])
def test_full_screen_tools_keep_working(layout, tool):
    """vim, less and top run in the alternate screen through the filter:
    the arrow keys, editing, paging and quitting work, and the terminal
    gets the alternate screen and back, with nothing that reaches beyond
    the screen. (top needs /proc, which the test grants.)"""
    text = "".join("line %d\n" % n for n in range(1, 201))
    (layout.workspace / "f.txt").write_text(text)
    if tool == "vim":
        steps = [(None, b"line 1"), (b"\x1b[B", None), (b"dd", None), (b":wq\r", None)]
        argv = ["vim", "-u", "NONE", "-i", "NONE", "-N", "f.txt"]
    elif tool == "less":
        steps = [
            (None, b"line 2"),
            (b"G", b"line 200"),
            (b"\x1b[A", None),
            (b"g", None),
            (b"q", None),
        ]
        argv = ["less", "f.txt"]
    else:
        steps = [(None, b"PID"), (b"q", None)]
        argv = ["top", "-d", "0.5"]
    output, code = _full_screen(layout, argv, steps)
    assert code == 0, output[-2000:]
    if tool == "vim":
        assert (layout.workspace / "f.txt").read_text().splitlines()[:2] == ["line 1", "line 3"]
    if tool != "top":
        assert b"\x1b[?1049h" in output and b"\x1b[?1049l" in output
    for removed in (b"\x1b]", b"\x1bP", b"\x1b[>", b"\x1b[?1h", b"\x1b=", b"\x1b(B"):
        assert removed not in output, removed
    import re

    assert re.search(rb"\x1b\[[0-9;]*[tnc]", output) is None, output


TTY_HARNESS = """
import json, os, sys
sys.path[:0] = {paths!r}
from vouch.tools import fence
mode = sys.argv[1]
if mode == "background":
    # A job of its own, not the terminal's foreground job.
    child = os.fork()
    if child:
        os.waitpid(child, 0)
        sys.exit(0)
    os.setpgid(0, 0)
if mode == "null-stdin":
    null = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null, 0)
code = fence.run_fenced(
    [sys.executable, "-c", {agent!r}],
    fence.FencePolicy(workspace={ws!r}, read_execute={rx!r}),
    notice=lambda m: None,
)
print("HARNESS", json.dumps({{"code": code, "tty": os.ttyname(1)}}), flush=True)
"""

TTY_AGENT = """
import os, sys
def name(fd):
    try:
        return os.ttyname(fd)
    except OSError:
        return None
print("AGENT", name(0), name(1), name(2), flush=True)
sys.stdout.write("\\x1b]52;c;cGxhbnRlZAo=\\x07\\x1b]0;agent-title\\x07colours\\x1b[31m!\\x1b[0m\\n")
sys.stdout.flush()
"""


@requires_fence
@pytest.mark.parametrize("mode", ["background", "null-stdin"])
def test_the_agent_never_gets_your_terminal(layout, mode):
    """In the background, or with standard input elsewhere, the agent still
    gets a terminal of its own for its output, and a terminal on standard
    input is replaced with /dev/null: it never holds yours. Escape
    sequences that set the clipboard or the title do not reach you."""
    import pty
    import select

    harness = TTY_HARNESS.format(
        paths=[REPO_ROOT], agent=TTY_AGENT, ws=str(layout.workspace), rx=PYTHON_PATHS
    )
    pid, master = pty.fork()
    if pid == 0:
        os.execv(sys.executable, [sys.executable, "-c", harness, mode])
    output = b""
    end = time.time() + 20
    while b"HARNESS" not in output and time.time() < end:
        ready, _, _ = select.select([master], [], [], 0.1)
        if ready:
            try:
                output += os.read(master, 4096)
            except OSError:
                break
    os.close(master)
    os.waitpid(pid, 0)
    text = output.decode("utf-8", "replace")
    names = text.split("AGENT ", 1)[1].split()[:3]
    harness_tty = json.loads(text.split("HARNESS ", 1)[1].splitlines()[0])["tty"]
    assert names[0] == "None", names
    assert names[1] != harness_tty and names[1] != "None", (names, harness_tty)
    assert b"\x1b]52" not in output and b"agent-title" not in output
    assert b"colours\x1b[31m!" in output


@requires_pid_namespace
def test_everyday_tools_work_in_the_pid_namespace(layout):
    """git, python -m venv and (where installed) node work inside the PID
    namespace, under the fence and the filter."""
    tools = """
import subprocess
env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_AUTHOR_NAME="a", GIT_AUTHOR_EMAIL="a@b",
           GIT_COMMITTER_NAME="a", GIT_COMMITTER_EMAIL="a@b")
def run(*argv):
    return subprocess.run(list(argv), env=env, capture_output=True, text=True, check=True).stdout
probe("git", lambda: (run("git", "init", "-q", "repo"), open("repo/f", "w").write("x"),
                      run("git", "-C", "repo", "add", "f"), run("git", "-C", "repo", "commit", "-q", "-m", "m"),
                      run("git", "-C", "repo", "log", "--oneline").count("\\n"))[-1])
probe("venv", lambda: (run(sys.executable, "-m", "venv", "v"), run("v/bin/python", "-c", "print(1)").strip())[-1])
import shutil
probe("node", lambda: run("node", "-e", "console.log(2)").strip() if shutil.which("node") else "2")
"""
    # Some system Pythons ship venv without ensurepip (Debian's python3
    # without python3-venv); there venv fails outside the fence as well.
    outside = subprocess.run(
        [sys.executable, "-m", "venv", str(layout.root / "probe-venv")], capture_output=True
    )
    code, results = run_agent(layout, tools)
    assert code == 0
    assert results["git"] == ["ok", 1], results
    if outside.returncode == 0:
        assert results["venv"] == ["ok", "1"], results
    assert results["node"] == ["ok", "2"], results
