"""Tests for kernel enforcement in ``vouch run`` (``vouch.tools.kernel_enforce``).

Most of these run anywhere: they check the grants, and they drive the
launcher with a stand-in helper that speaks the helper's protocol, so the
start-up gate, the fallback and the audit file are tested without
administrator rights. The kernel itself is tested by the Go integration tests
in ``ebpf/`` and, as administrator, by ``test_kernel_end_to_end`` below
(``VOUCH_EBPF_E2E=1``, run by the eBPF workflow).
"""

import errno
import json
import os
import signal
import socket
import sys
import textwrap
import time
from types import SimpleNamespace

import pytest

import vouch
from vouch import cli
from vouch.tools import fence
from vouch.tools.kernel_enforce import (
    KernelRefusedError,
    KernelSession,
    find_helper,
    load_grant_file,
    plan_kernel,
)
from vouch.tools.kernel_rules import compile_grant, rule_set_digest

INTENT = {"action": "run", "target": "agent", "resource": "urn:vouch:run"}


def _grant(keys, scope, delegatee=None, parent=None):
    intent = dict(INTENT, kernelScope=scope)
    if delegatee is not None:
        intent["delegatee"] = delegatee
    signer = vouch.Signer.from_keypair(keys) if hasattr(vouch, "Signer") else None
    if signer is not None:
        return signer.sign(intent, parent_credential=parent)
    return vouch.sign(keys, intent, parent_credential=parent)


@pytest.fixture(scope="module")
def keys():
    return SimpleNamespace(
        root=vouch.generate_identity(),
        agent=vouch.generate_identity(),
        sub=vouch.generate_identity(),
    )


ROOT_SCOPE = [
    {"kind": "file", "path": "/srv/project", "ops": ["read", "write"]},
    {"kind": "connect", "host": "127.0.0.1", "port": 8443},
]
SUB_SCOPE = [{"kind": "file", "path": "/srv/project/src", "ops": ["read"]}]


# ---------------------------------------------------------------------------
# Checking grants
# ---------------------------------------------------------------------------


def test_plan_single_grant(keys):
    grant = _grant(keys.root, ROOT_SCOPE)
    plan = plan_kernel([grant])
    assert plan.digests == [rule_set_digest(compile_grant(grant))]
    assert plan.issuers == [keys.root.did]
    report = plan.to_dict()
    assert report["grants"][0]["ruleSetDigest"] == plan.digests[0]


def test_plan_grant_chain(keys):
    root = _grant(keys.root, ROOT_SCOPE, delegatee=keys.agent.did)
    sub = _grant(keys.agent, SUB_SCOPE, delegatee=keys.sub.did, parent=root)
    plan = plan_kernel([root, sub])
    assert len(plan.digests) == 2


def test_plan_refuses_wider_child(keys):
    root = _grant(keys.root, SUB_SCOPE, delegatee=keys.agent.did)
    wider = _grant(keys.agent, ROOT_SCOPE, delegatee=keys.sub.did, parent=root)
    with pytest.raises(KernelRefusedError, match="allows more"):
        plan_kernel([root, wider])


def test_plan_refuses_unbound_chain(keys):
    root = _grant(keys.root, ROOT_SCOPE, delegatee=keys.agent.did)
    stray = _grant(keys.agent, SUB_SCOPE, delegatee=keys.sub.did)
    with pytest.raises(KernelRefusedError, match="not bound"):
        plan_kernel([root, stray])
    other = _grant(keys.root, ROOT_SCOPE, delegatee=keys.sub.did)
    sub = _grant(
        keys.agent,
        SUB_SCOPE,
        delegatee=keys.sub.did,
        parent=_grant(keys.root, ROOT_SCOPE, delegatee=keys.agent.did),
    )
    with pytest.raises(KernelRefusedError, match="delegatee"):
        plan_kernel([other, sub])


def test_plan_refuses_tampered_grant(keys):
    grant = _grant(keys.root, ROOT_SCOPE)
    tampered = json.loads(json.dumps(grant))
    tampered["credentialSubject"]["intent"]["kernelScope"].append(
        {"kind": "file", "path": "/", "ops": ["read", "write"]}
    )
    with pytest.raises(KernelRefusedError, match="does not verify"):
        plan_kernel([tampered])


def test_plan_records_whether_the_issuer_was_pinned(keys):
    grant = _grant(keys.root, ROOT_SCOPE)
    assert plan_kernel([grant]).issuer_pinned is False
    assert plan_kernel([grant]).to_dict()["issuerPinned"] is False
    pinned = plan_kernel([grant], trusted_issuer=keys.root.did)
    assert pinned.issuer_pinned is True and pinned.to_dict()["issuerPinned"] is True
    # A plan whose signatures were not checked has not pinned anything.
    unchecked = plan_kernel([grant], trusted_issuer=keys.root.did, verify_signatures=False)
    assert unchecked.issuer_pinned is False


def test_plan_refuses_other_issuer(keys):
    grant = _grant(keys.root, ROOT_SCOPE)
    with pytest.raises(KernelRefusedError, match="issued by"):
        plan_kernel([grant], trusted_issuer=keys.agent.did)
    assert plan_kernel([grant], trusted_issuer=keys.root.did)


def test_plan_refuses_bad_scope(keys):
    grant = _grant(keys.root, [{"kind": "file", "path": "relative", "ops": ["read"]}])
    with pytest.raises(KernelRefusedError, match="not absolute"):
        plan_kernel([grant])


def test_load_grant_file(tmp_path, keys):
    grant = _grant(keys.root, ROOT_SCOPE)
    one = tmp_path / "one.json"
    one.write_text(json.dumps(grant))
    assert load_grant_file(str(one)) == [grant]
    chain = tmp_path / "chain.json"
    chain.write_text(json.dumps([grant, grant]))
    assert len(load_grant_file(str(chain))) == 2
    for bad in ("[]", "[1]", "not json"):
        path = tmp_path / "bad.json"
        path.write_text(bad)
        with pytest.raises(KernelRefusedError):
            load_grant_file(str(path))


def test_find_helper(monkeypatch):
    monkeypatch.setenv("VOUCH_EBPF_HELPER", "sudo -n /opt/vouch-ebpf")
    assert find_helper() == ["sudo", "-n", "/opt/vouch-ebpf"]
    assert find_helper("/x/helper --flag") == ["/x/helper", "--flag"]


# ---------------------------------------------------------------------------
# The launcher with a stand-in helper
# ---------------------------------------------------------------------------

FAKE_HELPER = textwrap.dedent(
    """
    import json, os, sys
    mode = os.environ["FAKE_MODE"]
    log = open(os.environ["FAKE_LOG"], "a")
    request = json.loads(sys.stdin.readline())
    log.write(json.dumps({"request": request, "pid": os.getpid(), "sid": os.getsid(0)}) + "\\n")
    log.flush()
    def say(obj):
        sys.stdout.write(json.dumps(obj) + "\\n"); sys.stdout.flush()
    if mode == "off":
        say({"status": "off", "reason": "this test machine has no BPF LSM"}); sys.exit(0)
    if mode == "refused":
        say({"status": "refused", "reason": "grant 1: the rule set does not match its digest"}); sys.exit(1)
    if mode == "crash":
        sys.exit(3)
    files = "off" if mode == "ready-net" else "on"
    group = {"cgroupId": 7, "digest": request["digests"][0]}
    ready = {"status": "ready", "files": files, "filesReason": "no BPF LSM here", "network": "on",
             "profile": "vouch-kernel-rules/1", "groups": [group]}
    if "breakerStart" in request and mode != "no-breaker":
        ready["breaker"] = "on"
        ready["breakerStart"] = request["breakerStart"]
        if mode == "warn":
            ready["breakerWarnings"] = ["the labeled folder '/srv/x' holds 1 link(s) that lead outside it"]
    if os.environ.get("FAKE_CGROUP"):
        group["cgroup"] = os.environ["FAKE_CGROUP"]
        ready["killFile"] = os.environ["FAKE_KILL_FILE"]
    say(ready)
    for line in sys.stdin:
        msg = json.loads(line)
        pid = msg["place"]
        # The agent must still be waiting at the gate: it has not run yet.
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            started = f.read().split(b"\\0")[0]
        log.write(json.dumps({"place": pid, "argv0": started.decode()}) + "\\n"); log.flush()
        if mode == "place-fails":
            say({"status": "error", "reason": "process was not started by the launcher"})
            continue
        say({"placed": pid})
        say({"event": {"type": "decision", "decision": "deny", "object": "/etc/shadow"}})
        if mode == "trip":
            say({"event": {"type": "decision", "decision": "deny", "reason": "breaker",
                           "breaker": {"before": ["private_data", "untrusted_input"],
                                       "after": ["private_data", "untrusted_input"],
                                       "refused": ["exfiltration"]}}})
        if mode == "dies":
            # Killed outright while the agent runs: the output just ends.
            import time
            time.sleep(0.5)
            os._exit(9)
    if mode == "no-done":
        # Ends without confirming that the tree was ended.
        sys.exit(0)
    say({"event": {"type": "summary", "stats": {"denied": 1}}})
    lost = 2 if mode == "flooded" else 0
    done = {"status": "done", "stats": {"denied": 1, "allowed": 0, "unreportedDenials": lost}}
    if ready.get("breaker") == "on":
        done["breaker"] = {"state": ["private_data"], "start": ready["breakerStart"], "trips": 1}
    say(done)
    """
)


@pytest.fixture
def fake_helper(tmp_path, monkeypatch):
    script = tmp_path / "fake_helper.py"
    script.write_text(FAKE_HELPER)
    log = tmp_path / "helper.log"
    monkeypatch.setenv("FAKE_LOG", str(log))

    def make(mode):
        monkeypatch.setenv("FAKE_MODE", mode)
        return [sys.executable, str(script)]

    make.log = log
    return make


def _plan(keys):
    return plan_kernel([_grant(keys.root, ROOT_SCOPE)])


def _workspace(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    return ws


def _run(tmp_path, keys, helper, marker, script=None, **kwargs):
    ws = _workspace(tmp_path)
    policy = fence.FencePolicy(workspace=str(ws), read_execute=(sys.prefix, sys.base_prefix))
    notices = []
    if script is None:
        script = "open('%s', 'w').write('ran')" % marker
    code = fence.run_fenced(
        [sys.executable, "-c", script],
        policy,
        allow_unfenced=True,
        kernel=_plan(keys),
        kernel_helper=helper,
        notice=notices.append,
        **kwargs,
    )
    return code, notices


def test_helper_missing_falls_back_and_says_so(tmp_path, keys, monkeypatch):
    monkeypatch.delenv("VOUCH_EBPF_HELPER", raising=False)
    monkeypatch.setenv("PATH", "/nonexistent")
    audit = tmp_path / "audit.jsonl"
    marker = tmp_path / "ws" / "marker"
    code, notices = _run(tmp_path, keys, None, marker, audit_path=str(audit), require_kernel=False)
    assert code == 0
    assert marker.read_text() == "ran"
    assert len(notices) == 1 and "kernel enforcement is off" in notices[0]
    assert "not installed" in notices[0]
    status = json.loads(audit.read_text().splitlines()[0])
    assert status["kernelEnforcement"] == "off"


def test_helper_off_falls_back(tmp_path, keys, fake_helper):
    marker = tmp_path / "ws" / "marker"
    report = tmp_path / "report.json"
    code, notices = _run(
        tmp_path, keys, fake_helper("off"), marker, report_path=str(report), require_kernel=False
    )
    assert code == 0 and marker.read_text() == "ran"
    assert "no BPF LSM" in notices[0]
    kernel = json.loads(report.read_text())["kernel"]
    assert kernel["enforced"] is False
    assert kernel["reason"] == "this test machine has no BPF LSM"
    assert kernel["syscallFilter"] in ("fallback", "off")


def test_grant_refuses_to_run_when_kernel_off(tmp_path, keys, fake_helper, monkeypatch):
    """With a grant, kernel enforcement is required unless the caller opts out."""
    marker = tmp_path / "ws" / "marker"
    with pytest.raises(fence.FenceUnavailableError, match="kernel enforcement is off"):
        _run(tmp_path, keys, fake_helper("off"), marker)
    assert not marker.exists()
    monkeypatch.delenv("VOUCH_EBPF_HELPER", raising=False)
    monkeypatch.setenv("PATH", "/nonexistent")
    again = tmp_path / "again"
    again.mkdir()
    with pytest.raises(fence.FenceUnavailableError, match="not installed"):
        _run(again, keys, None, again / "ws" / "marker")
    assert not (again / "ws" / "marker").exists()


def test_grant_refuses_to_run_with_file_rules_off(tmp_path, keys, fake_helper):
    """Connection rules alone are not the grant: the run stops unless the
    caller opts out, and then it says what is and is not enforced."""
    marker = tmp_path / "ws" / "marker"
    with pytest.raises(fence.FenceUnavailableError, match="file rules are off"):
        _run(tmp_path, keys, fake_helper("ready-net"), marker)
    assert not marker.exists()
    again = tmp_path / "again"
    again.mkdir()
    marker = again / "ws" / "marker"
    code, notices = _run(again, keys, fake_helper("ready-net"), marker, require_kernel=False)
    assert code == 0 and marker.read_text() == "ran"
    assert "connection rules are enforced" in notices[0]
    assert "system call filter refuses local (Unix) sockets" in notices[0]


def test_helper_refusal_stops_the_run(tmp_path, keys, fake_helper):
    marker = tmp_path / "ws" / "marker"
    with pytest.raises(KernelRefusedError, match="does not match"):
        _run(tmp_path, keys, fake_helper("refused"), marker)
    assert not marker.exists()


def test_helper_crash_falls_back(tmp_path, keys, fake_helper):
    marker = tmp_path / "ws" / "marker"
    code, notices = _run(tmp_path, keys, fake_helper("crash"), marker, require_kernel=False)
    assert code == 0
    assert "stopped before it was ready" in notices[0]


def test_agent_waits_until_placed_and_decisions_are_audited(tmp_path, keys, fake_helper):
    marker = tmp_path / "ws" / "marker"
    audit = tmp_path / "audit.jsonl"
    report = tmp_path / "report.json"
    plan = _plan(keys)
    code, notices = _run(
        tmp_path, keys, fake_helper("ready"), marker, audit_path=str(audit), report_path=str(report)
    )
    assert code == 0 and notices == []
    assert marker.read_text() == "ran"
    log = [json.loads(line) for line in fake_helper.log.read_text().splitlines()]
    assert log[0]["request"]["digests"] == plan.digests
    # The helper learns who its launcher is, and runs in a session of its own,
    # out of reach of the terminal's Ctrl-C and hang-up.
    assert log[0]["request"]["launcher"] == os.getpid()
    assert log[0]["sid"] == log[0]["pid"] != os.getsid(0)
    # When the helper placed it, the agent was still the launcher's copy of
    # Python waiting at the gate, not yet the command.
    assert log[1]["place"] > 0
    lines = [json.loads(line) for line in audit.read_text().splitlines()]
    assert lines[0]["type"] == "status" and lines[0]["kernelEnforcement"] == "on"
    assert lines[0]["ruleSetDigests"] == plan.digests
    assert {"type": "decision", "decision": "deny", "object": "/etc/shadow"} in lines
    assert lines[-1]["type"] == "summary"
    kernel = json.loads(report.read_text())["kernel"]
    assert kernel["enforced"] is True and kernel["stats"]["denied"] == 1
    assert kernel["syscallFilter"] == "on"


def test_unreported_refusals_are_said(tmp_path, keys, fake_helper):
    marker = tmp_path / "ws" / "marker"
    report = tmp_path / "report.json"
    code, notices = _run(tmp_path, keys, fake_helper("flooded"), marker, report_path=str(report))
    assert code == 0
    assert any("2 kernel refusals were made but not written out" in n for n in notices)
    assert json.loads(report.read_text())["kernel"]["stats"]["unreportedDenials"] == 2


def test_place_failure_stops_the_agent(tmp_path, keys, fake_helper):
    marker = tmp_path / "ws" / "marker"
    with pytest.raises(fence.FenceStartError, match="could not place"):
        _run(tmp_path, keys, fake_helper("place-fails"), marker)
    assert not marker.exists()


def test_audit_needs_a_grant(tmp_path):
    ws = _workspace(tmp_path)
    with pytest.raises(fence.FenceError, match="needs a grant"):
        fence.run_fenced(
            ["true"],
            fence.FencePolicy(workspace=str(ws)),
            allow_unfenced=True,
            audit_path=str(tmp_path / "a.jsonl"),
        )


def test_audit_inside_the_fence_refused(tmp_path, keys, fake_helper):
    ws = _workspace(tmp_path)
    with pytest.raises(fence.FenceError, match="can write"):
        fence.run_fenced(
            ["true"],
            fence.FencePolicy(workspace=str(ws)),
            allow_unfenced=True,
            kernel=_plan(keys),
            kernel_helper=fake_helper("ready"),
            audit_path=str(ws / "audit.jsonl"),
        )


def test_session_start_without_helper():
    session = KernelSession.start(SimpleNamespace(grants=[], digests=[], breaker=False), None)
    assert not session.enforced and "not installed" in session.reason


def test_helper_death_stops_the_agent(tmp_path, keys, fake_helper):
    """If the helper is killed outright, the kernel drops its rules. The
    launcher sees the helper's output end, stops the agent at once and
    records that kernel enforcement ended early."""
    marker = tmp_path / "ws" / "marker"
    report = tmp_path / "report.json"
    script = "import time; time.sleep(30); open('%s', 'w').write('ran')" % marker
    started = time.monotonic()
    code, notices = _run(
        tmp_path, keys, fake_helper("dies"), marker, script=script, report_path=str(report)
    )
    assert time.monotonic() - started < 15
    assert code == 128 + signal.SIGKILL
    assert not marker.exists()
    assert any("ended early" in n for n in notices)
    kernel = json.loads(report.read_text())["kernel"]
    assert kernel["enforced"] is False and kernel["endedEarly"] is True


def test_helper_death_ends_the_whole_tree_at_once(tmp_path, keys, fake_helper, monkeypatch):
    """When the helper is lost, the launcher ends the agent's whole tree at
    once through the root group's cgroup.kill, which the helper handed
    over; a kill file outside the root group is never written."""
    root = tmp_path / "cgroup-root"
    root.mkdir()
    kill = root / "cgroup.kill"
    kill.write_text("")
    monkeypatch.setenv("FAKE_CGROUP", str(root))
    monkeypatch.setenv("FAKE_KILL_FILE", str(kill))
    marker = tmp_path / "ws" / "marker"
    script = "import time; time.sleep(30); open('%s', 'w').write('ran')" % marker
    code, notices = _run(tmp_path, keys, fake_helper("dies"), marker, script=script)
    assert code == 128 + signal.SIGKILL
    assert kill.read_text() == "1"

    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    stray = elsewhere / "cgroup.kill"
    stray.write_text("")
    monkeypatch.setenv("FAKE_KILL_FILE", str(stray))
    other = tmp_path / "second"
    other.mkdir()
    code, _ = _run(other, keys, fake_helper("dies"), other / "ws" / "marker", script=script)
    assert code == 128 + signal.SIGKILL
    assert stray.read_text() == ""


def _killable_session(tmp_path, events):
    from vouch.tools import kernel_enforce

    root = tmp_path / "cgroup-root"
    root.mkdir()
    (root / "cgroup.kill").write_text("")
    (root / "cgroup.procs").write_text("")
    if events is not None:
        (root / "cgroup.events").write_text(events)
    ready = {"groups": [{"cgroup": str(root)}], "killFile": str(root / "cgroup.kill")}
    return kernel_enforce.KernelSession(status="ready", ready=ready), root


def test_cgroup_kill_waits_for_the_tree_to_empty(tmp_path, monkeypatch):
    """After cgroup.kill the launcher waits until cgroup.events says the
    tree is empty, so nothing runs while a killed process still writes."""
    import threading

    from vouch.tools import kernel_enforce

    session, root = _killable_session(tmp_path, "populated 1\nfrozen 0\n")
    calls = []
    monkeypatch.setattr(kernel_enforce, "_kill_in_cgroup", lambda *a: calls.append(a))
    emptied = []

    def empty_later():
        time.sleep(0.3)
        emptied.append(time.monotonic())
        (root / "cgroup.events").write_text("populated 0\nfrozen 0\n")

    flipper = threading.Thread(target=empty_later)
    flipper.start()
    session._end_cgroup_members()
    returned = time.monotonic()
    flipper.join()
    assert (root / "cgroup.kill").read_text() == "1"
    assert emptied and returned >= emptied[0]
    assert calls == []


def test_cgroup_kill_falls_back_when_the_tree_stays_busy(tmp_path, monkeypatch):
    """If the tree is still busy after the wait, or cgroup.events cannot be
    read, the launcher goes on to end the members one by one."""
    from vouch.tools import kernel_enforce

    if not hasattr(os, "pidfd_open"):
        pytest.skip("needs pidfd_open")
    monkeypatch.setattr(kernel_enforce, "_KILL_WAIT", 0.2)
    for events in ("populated 1\n", None):
        case = tmp_path / ("busy" if events else "unreadable")
        case.mkdir()
        session, root = _killable_session(case, events)
        (root / "cgroup.procs").write_text("4242\n")
        calls = []
        monkeypatch.setattr(
            kernel_enforce, "_kill_in_cgroup", lambda *a, _calls=calls: _calls.append(a)
        )
        started = time.monotonic()
        session._end_cgroup_members()
        assert (root / "cgroup.kill").read_text() == "1"
        assert calls and calls[0][0] == 4242 and calls[0][1] == str(root)
        if events:
            assert time.monotonic() - started >= 0.2


def test_cgroup_member_check_compares_whole_paths(tmp_path):
    """Without cgroup.kill, a process is ended only when its cgroup is the
    agent's cgroup itself, compared as a whole path, never by a suffix."""
    import subprocess

    from vouch.tools import kernel_enforce

    if not hasattr(os, "pidfd_open"):
        pytest.skip("needs pidfd_open")
    child = subprocess.Popen(["sleep", "30"])
    try:
        with open("/proc/%d/cgroup" % child.pid) as handle:
            rel = [line[3:].strip() for line in handle if line.startswith("0::")]
        if not rel or rel[0] in ("", "/"):
            pytest.skip("this process has no cgroup v2 path of its own")
        mount = "/fake/cgroup"
        kernel_enforce._kill_in_cgroup(child.pid, "/fake/cgroup/extra" + rel[0], [mount])
        time.sleep(0.2)
        assert child.poll() is None
        kernel_enforce._kill_in_cgroup(child.pid, mount + rel[0], [mount])
        assert child.wait(timeout=5) == -signal.SIGKILL
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()


class _FillsUp:
    """An audit file on a disk the agent fills: the first line (the status
    line) is written, every later flush fails with ENOSPC."""

    def __init__(self, real):
        self.real, self.flushes = real, 0

    def write(self, text):
        return self.real.write(text)

    def flush(self):
        self.flushes += 1
        if self.flushes > 1:
            raise OSError(errno.ENOSPC, "No space left on device")
        self.real.flush()

    def close(self):
        self.real.close()


class _Breaks(_FillsUp):
    """An audit file whose writer fails with an unexpected error."""

    def flush(self):
        self.flushes += 1
        if self.flushes > 1:
            raise RuntimeError("unexpected")
        self.real.flush()


def test_full_audit_disk_still_stops_the_agent_when_the_helper_dies(
    tmp_path, keys, fake_helper, monkeypatch
):
    """An agent that fills the disk under the audit file must not stop the
    launcher from reading the helper: the helper dying later still stops the
    agent at once, and the report says the audit file is incomplete."""
    real_open = fence._open_audit
    monkeypatch.setattr(fence, "_open_audit", lambda p: _FillsUp(real_open(p)))
    marker = tmp_path / "ws" / "marker"
    report = tmp_path / "report.json"
    script = "import time; time.sleep(30); open('%s', 'w').write('ran')" % marker
    started = time.monotonic()
    code, notices = _run(
        tmp_path,
        keys,
        fake_helper("dies"),
        marker,
        script=script,
        report_path=str(report),
        audit_path=str(tmp_path / "audit.jsonl"),
    )
    assert time.monotonic() - started < 15
    assert code == 128 + signal.SIGKILL
    assert not marker.exists()
    kernel = json.loads(report.read_text())["kernel"]
    assert kernel["enforced"] is False and kernel["endedEarly"] is True
    assert kernel["auditComplete"] is False
    assert any("audit file" in n for n in notices)


def test_full_audit_disk_is_reported(tmp_path, keys, fake_helper, monkeypatch):
    real_open = fence._open_audit
    monkeypatch.setattr(fence, "_open_audit", lambda p: _FillsUp(real_open(p)))
    marker = tmp_path / "ws" / "marker"
    report = tmp_path / "report.json"
    code, notices = _run(
        tmp_path,
        keys,
        fake_helper("ready"),
        marker,
        report_path=str(report),
        audit_path=str(tmp_path / "audit.jsonl"),
    )
    assert code == 0 and marker.read_text() == "ran"
    kernel = json.loads(report.read_text())["kernel"]
    assert kernel["enforced"] is True and kernel["auditComplete"] is False
    assert kernel["stats"]["denied"] == 1
    assert any("audit file" in n and "No space left" in n for n in notices)


def test_complete_audit_is_reported(tmp_path, keys, fake_helper):
    marker = tmp_path / "ws" / "marker"
    report = tmp_path / "report.json"
    code, _ = _run(
        tmp_path,
        keys,
        fake_helper("ready"),
        marker,
        report_path=str(report),
        audit_path=str(tmp_path / "audit.jsonl"),
    )
    assert code == 0
    assert json.loads(report.read_text())["kernel"]["auditComplete"] is True


def test_reader_failure_stops_the_agent(tmp_path, keys, fake_helper, monkeypatch):
    """If the launcher cannot go on reading the helper for any reason, it
    can no longer tell whether enforcement holds, so the agent stops."""
    real_open = fence._open_audit
    monkeypatch.setattr(fence, "_open_audit", lambda p: _Breaks(real_open(p)))
    marker = tmp_path / "ws" / "marker"
    report = tmp_path / "report.json"
    script = "import time; time.sleep(30); open('%s', 'w').write('ran')" % marker
    started = time.monotonic()
    code, notices = _run(
        tmp_path,
        keys,
        fake_helper("ready"),
        marker,
        script=script,
        report_path=str(report),
        audit_path=str(tmp_path / "audit.jsonl"),
    )
    assert time.monotonic() - started < 15
    assert code == 128 + signal.SIGKILL
    assert not marker.exists()
    kernel = json.loads(report.read_text())["kernel"]
    assert kernel["enforced"] is False and kernel["endedEarly"] is True
    assert any("ended early" in n for n in notices)


def test_missing_done_reply_is_not_enforced(tmp_path, keys, fake_helper):
    """A helper that ends without confirming it ended the agent's tree
    leaves the run unconfirmed: the report says it was not enforced."""
    marker = tmp_path / "ws" / "marker"
    report = tmp_path / "report.json"
    code, notices = _run(tmp_path, keys, fake_helper("no-done"), marker, report_path=str(report))
    assert code == 0 and marker.read_text() == "ran"
    kernel = json.loads(report.read_text())["kernel"]
    assert kernel["enforced"] is False
    assert "did not confirm" in kernel["reason"]
    assert any("did not confirm" in n for n in notices)


def test_no_new_privileges_always_set_with_a_grant(tmp_path, keys, fake_helper, monkeypatch):
    """With a grant, the agent can never gain privileges through a setuid
    program, even where neither Landlock nor the system call filter runs."""
    monkeypatch.setattr(fence, "landlock_abi", lambda: 0)
    monkeypatch.setattr(fence, "_syscall_filter", lambda fallback, **_kw: None)
    marker = tmp_path / "ws" / "marker"
    script = (
        "open(%r, 'w').write([l for l in open('/proc/self/status') "
        "if l.startswith('NoNewPrivs')][0])" % str(marker)
    )
    code, _ = _run(
        tmp_path,
        keys,
        fake_helper("ready"),
        marker,
        script=script,
        allow_grant_without_landlock=True,
        require_kernel=False,
    )
    assert code == 0
    assert marker.read_text().split() == ["NoNewPrivs:", "1"]


def test_grant_needs_the_filter_unless_kernel_optional(tmp_path, keys, fake_helper, monkeypatch):
    """On a machine the system call filter is not written for, a grant does
    not run, even with the BPF security programs loaded, unless
    --kernel-optional is given: the filter keeps the agent away from the
    run's supervisor and refuses changing a file's owner."""
    monkeypatch.setattr(fence, "_syscall_filter", lambda fallback, **_kw: None)
    sub = tmp_path / "required"
    sub.mkdir()
    marker = sub / "ws" / "marker"
    with pytest.raises(fence.FenceUnavailableError, match="partly off"):
        _run(sub, keys, fake_helper("ready"), marker)
    assert not marker.exists()
    sub = tmp_path / "optional"
    sub.mkdir()
    marker = sub / "ws" / "marker"
    code, notices = _run(sub, keys, fake_helper("ready"), marker, require_kernel=False)
    assert code == 0 and marker.read_text() == "ran"
    assert any("x86-64 and 64-bit Arm only" in n for n in notices), notices


def test_socket_on_standard_streams_refused(tmp_path):
    """A socket on standard input or output was made outside the agent's
    tree; an Internet one is refused, a connected local one is fine."""
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listening = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listening.bind(str(tmp_path / "l.sock"))
    listening.listen(1)
    unbound = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    left, right = socket.socketpair()
    read_end, write_end = os.pipe()
    try:
        for sock in (udp, tcp, listening, unbound):
            with pytest.raises(fence.FenceError, match="socket"):
                fence._refuse_socket_stdio((read_end, sock.fileno()))
        fence._refuse_socket_stdio((read_end, write_end, left.fileno()))
        fence._refuse_socket_stdio((99999,))  # closed descriptors are fine
    finally:
        for sock in (udp, tcp, listening, unbound, left, right):
            sock.close()
        os.close(read_end)
        os.close(write_end)


STDIO_SOCKET_RUN = textwrap.dedent(
    """
    import sys
    from types import SimpleNamespace
    from vouch.tools import fence

    plan = SimpleNamespace(grants=[], digests=[], breaker=False)
    try:
        fence.run_fenced(["true"], fence.FencePolicy(workspace=sys.argv[1]), allow_unfenced=True,
                         kernel=plan, kernel_helper=["false"], require_kernel=False)
    except fence.FenceError as exc:
        print("refused:", exc)
        sys.exit(0)
    print("ran")
    """
)


def test_run_with_socket_stdin_refused(tmp_path):
    import subprocess

    ws = _workspace(tmp_path)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        out = subprocess.run(
            [sys.executable, "-c", STDIO_SOCKET_RUN, str(ws)],
            stdin=udp.fileno(),
            env=dict(os.environ, PYTHONPATH=os.path.dirname(os.path.dirname(vouch.__file__))),
            capture_output=True,
            text=True,
            timeout=60,
        )
    finally:
        udp.close()
    assert out.stdout.startswith("refused:") and "socket" in out.stdout, (out.stdout, out.stderr)


AGENT_SOCKETS = textwrap.dedent(
    """
    import errno, fcntl, json, os, signal, socket, sys

    out, bus = sys.argv[1], sys.argv[2]
    results = {}

    def attempt(name, fn):
        try:
            fn()
            results[name] = 0
        except OSError as exc:
            results[name] = exc.errno

    def unix_connect():
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(bus)

    def listen():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        s.listen(1)

    def setown():
        r, w = os.pipe()
        fcntl.fcntl(r, fcntl.F_SETOWN, os.getppid())

    attempt("unix_connect", unix_connect)
    attempt("unix_pair", lambda: socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM))
    attempt("unix_pair_dgram", lambda: socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM))
    attempt("tcp", lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM))
    attempt("udp6", lambda: socket.socket(socket.AF_INET6, socket.SOCK_DGRAM))
    attempt("ping", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP))
    attempt("packet", lambda: socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0))
    attempt("netlink_route", lambda: socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0))
    attempt("netlink_uevent", lambda: socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 15))
    def io_uring():
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        params = ctypes.create_string_buffer(120)
        fd = libc.syscall(ctypes.c_long(425), ctypes.c_uint(1), params)
        if fd < 0:
            raise OSError(ctypes.get_errno(), "io_uring_setup")
        os.close(fd)

    def signal_io(how):
        r, w = os.pipe()
        if how == "setsig":
            fcntl.fcntl(r, 10, signal.SIGUSR1)  # F_SETSIG
        elif how == "setasync":
            fcntl.fcntl(r, fcntl.F_SETFL, fcntl.fcntl(r, fcntl.F_GETFL) | os.O_ASYNC)
        else:
            fcntl.ioctl(r, 0x5452, b"\\x01\\x00\\x00\\x00")  # FIOASYNC

    attempt("listen", listen)
    attempt("setown", setown)
    for how in ("setsig", "setasync", "fioasync"):
        attempt(how, lambda: signal_io(how))
    attempt("io_uring", io_uring)
    with open(out, "w") as f:
        json.dump(results, f)
    """
)


def _socket_results(tmp_path, keys, helper, **kwargs):
    ws = _workspace(tmp_path)
    out = ws / "results.json"
    bus = tmp_path / "bus.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(bus))
    server.listen(1)
    try:
        code = fence.run_fenced(
            [sys.executable, "-I", "-c", AGENT_SOCKETS, str(out), str(bus)],
            fence.FencePolicy(workspace=str(ws), read_execute=(sys.prefix, sys.base_prefix)),
            allow_unfenced=True,
            kernel=_plan(keys),
            kernel_helper=helper,
            notice=lambda _m: None,
            **kwargs,
        )
    finally:
        server.close()
    assert code == 0
    return json.loads(out.read_text())


needs_filter = pytest.mark.skipif(
    fence._syscall_filter(True) is None, reason="the filter is written for x86-64 and 64-bit Arm"
)


@needs_filter
def test_fallback_filter_refuses_local_sockets_and_listening(tmp_path, keys, fake_helper):
    """Without BPF LSM, a system call filter keeps the agent away from local
    services (such as the session bus), from listening, and from socket kinds
    the connection rules do not judge."""
    got = _socket_results(tmp_path, keys, fake_helper("ready-net"), require_kernel=False)
    for name in (
        "unix_connect",
        "unix_pair_dgram",
        "ping",
        "packet",
        "netlink_uevent",
        "listen",
        "io_uring",
    ):
        assert got[name] == errno.EPERM, (name, got)
    for name in ("setown", "setsig", "setasync", "fioasync"):
        assert got[name] == errno.EPERM, (name, got)
    for name in ("unix_pair", "tcp", "udp6", "netlink_route"):
        assert got[name] == 0, (name, got)


@needs_filter
def test_filter_with_bpf_lsm_leaves_sockets_to_the_kernel(tmp_path, keys, fake_helper):
    """Where the kernel's own socket checks are loaded, the filter only stops
    I/O signals being aimed at other processes."""
    got = _socket_results(tmp_path, keys, fake_helper("ready"))
    for name in ("setown", "setsig", "setasync", "fioasync"):
        assert got[name] == errno.EPERM, (name, got)
    assert got["unix_pair_dgram"] == 0 and got["tcp"] == 0
    # This stand-in helper loads no kernel programs, so the connection is made.
    assert got["unix_connect"] == 0


def test_filter_program_shape():
    for fallback, grant in ((False, False), (False, True), (True, True)):
        program = fence._syscall_filter(fallback, grant=grant)
        if program is None:
            pytest.skip("the filter is written for x86-64 and 64-bit Arm")
        assert len(program) % 8 == 0 and len(program) // 8 < 256
    assert len(fence._syscall_filter(True)) > len(fence._syscall_filter(False))
    # Without a grant the filter refuses metadata changes, which with a
    # grant and BPF LSM the kernel programs judge instead.
    assert fence._syscall_filter(False) != fence._syscall_filter(False, grant=False)
    # Without a grant there is no fallback: the kernel rules are not in play.
    assert fence._syscall_filter(True, grant=False) == fence._syscall_filter(False, grant=False)


AGENT_PROCS = textwrap.dedent(
    """
    import json, os, resource, sys

    out, target, ioprio_set = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    results = {}

    def attempt(name, fn):
        try:
            fn()
            results[name] = 0
        except OSError as exc:
            results[name] = exc.errno

    def ioprio(pid):
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        if libc.syscall(ctypes.c_long(ioprio_set), 1, pid, 3 << 13) < 0:
            raise OSError(ctypes.get_errno(), "ioprio_set")

    core = resource.RLIMIT_CORE
    attempt("prlimit_other", lambda: resource.prlimit(target, core, (0, 0)))
    attempt("prlimit_other_read", lambda: resource.prlimit(target, core))
    attempt("prlimit_self", lambda: resource.prlimit(0, core, (0, 0)))
    attempt("renice_other", lambda: os.setpriority(os.PRIO_PROCESS, target, 19))
    attempt("renice_group", lambda: os.setpriority(os.PRIO_PGRP, target, 19))
    attempt("renice_self", lambda: os.nice(1))
    attempt("ioprio_other", lambda: ioprio(target))
    attempt("ioprio_self", lambda: ioprio(0))
    attempt("affinity_other", lambda: os.sched_setaffinity(target, {0}))
    attempt("affinity_self", lambda: os.sched_setaffinity(0, os.sched_getaffinity(0)))
    attempt(
        "scheduler_other",
        lambda: os.sched_setscheduler(target, os.SCHED_IDLE, os.sched_param(0)),
    )
    with open(out, "w") as f:
        json.dump(results, f)
    """
)


@needs_filter
def test_fallback_filter_keeps_other_processes_settings(tmp_path, keys, fake_helper, monkeypatch):
    """Without BPF LSM, the filter lets the agent change resource limits,
    nice value, disk priority and scheduling for itself only, so it cannot
    end or slow down the user's other processes (a CPU time limit of 0 kills
    a process)."""
    import platform
    import resource
    import subprocess

    # The filter is what this checks: in a PID namespace the target would
    # not even be visible.
    monkeypatch.setattr(fence, "_USE_PID_NAMESPACE", False)
    nr = fence._FILTER_ARCH[platform.machine()][1]
    target = subprocess.Popen(["sleep", "60"], start_new_session=True)
    try:
        # The target starts with the settings of whatever runs these tests (a
        # suite started with `nice` gives it a nice value of 10): the agent
        # must leave them as they were.
        limit = resource.prlimit(target.pid, resource.RLIMIT_CORE)
        priority = os.getpriority(os.PRIO_PROCESS, target.pid)
        scheduler = os.sched_getscheduler(target.pid)
        ws = _workspace(tmp_path)
        out = ws / "results.json"
        code = fence.run_fenced(
            [
                sys.executable,
                "-I",
                "-c",
                AGENT_PROCS,
                str(out),
                str(target.pid),
                str(nr["ioprio_set"]),
            ],
            fence.FencePolicy(workspace=str(ws), read_execute=(sys.prefix, sys.base_prefix)),
            allow_unfenced=True,
            kernel=_plan(keys),
            kernel_helper=fake_helper("ready-net"),
            require_kernel=False,
            notice=lambda _m: None,
        )
        assert code == 0
        got = json.loads(out.read_text())
        for name in (
            "prlimit_other",
            "renice_other",
            "renice_group",
            "ioprio_other",
            "affinity_other",
            "scheduler_other",
        ):
            assert got[name] == errno.EPERM, (name, got)
        for name in (
            "prlimit_other_read",
            "prlimit_self",
            "renice_self",
            "ioprio_self",
            "affinity_self",
        ):
            assert got[name] == 0, (name, got)
        assert resource.prlimit(target.pid, resource.RLIMIT_CORE) == limit
        assert os.getpriority(os.PRIO_PROCESS, target.pid) == priority
        assert os.sched_getscheduler(target.pid) == scheduler
    finally:
        target.kill()
        target.wait()


AGENT_FILE_CONTROLS = textwrap.dedent(
    """
    import fcntl, json, os, sys

    out = sys.argv[1]
    results = {}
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
        ("fs_getversion", 0x80087601),
    ):
        try:
            fcntl.ioctl(fd, cmd, bytearray(4096), True)
            results[name] = 0
        except OSError as exc:
            results[name] = exc.errno
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    attr = ctypes.create_string_buffer(32)
    if libc.syscall(ctypes.c_long(469), -100, b".", attr, ctypes.c_size_t(24), 0) < 0:
        results["file_setattr"] = ctypes.get_errno()
    else:
        results["file_setattr"] = 0
    with open(out, "w") as f:
        json.dump(results, f)
    """
)


@needs_filter
@pytest.mark.skipif(fence.landlock_abi() == 0, reason="needs Landlock")
def test_fence_filter_refuses_subvolume_and_file_controls(tmp_path):
    """With or without a grant, the fenced agent cannot make, snapshot or
    remove a btrfs or bcachefs subvolume, or change a file's flags or
    version number through a read-only descriptor: Landlock does not see
    these file controls. Reading a file's version still works where the file
    system has one."""
    ws = _workspace(tmp_path)
    out = ws / "results.json"
    report = tmp_path / "report.json"
    code = fence.run_fenced(
        [sys.executable, "-I", "-c", AGENT_FILE_CONTROLS, str(out)],
        fence.FencePolicy(workspace=str(ws), read_execute=(sys.prefix, sys.base_prefix)),
        report_path=str(report),
    )
    assert code == 0
    got = json.loads(out.read_text())
    for name, value in got.items():
        if name == "fs_getversion":
            assert value != errno.EPERM, got
        else:
            assert value == errno.EPERM, (name, got)
    assert json.loads(report.read_text())["syscallFilter"] == "fence"


AGENT_SHARED = textwrap.dedent(
    """
    import ctypes, json, sys

    out = sys.argv[1]
    nr = json.loads(sys.argv[2])
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    results = {}

    def call(name, number, *args):
        if libc.syscall(ctypes.c_long(number), *args) < 0:
            results[name] = ctypes.get_errno()
        else:
            results[name] = 0

    IPC_PRIVATE, IPC_CREAT = 0, 0o1000
    call("shmget", nr["shmget"], IPC_PRIVATE, ctypes.c_size_t(4096), IPC_CREAT | 0o600)
    call("semget", nr["semget"], IPC_PRIVATE, 1, IPC_CREAT | 0o600)
    call("msgget", nr["msgget"], IPC_PRIVATE, IPC_CREAT | 0o600)
    # add_key("user", "vouch-test", "x", 1, KEY_SPEC_SESSION_KEYRING)
    call("add_key", nr["add_key"], b"user", b"vouch-test", b"x", ctypes.c_size_t(1), -3)
    # keyctl(KEYCTL_GET_KEYRING_ID, KEY_SPEC_USER_KEYRING, 0)
    call("keyctl", nr["keyctl"], 0, -4, 0)
    # fanotify_init(FAN_CLASS_NOTIF | FAN_REPORT_FID, O_RDONLY)
    call("fanotify_init", nr["fanotify_init"], 0x200, 0)
    with open(out, "w") as f:
        json.dump(results, f)
    """
)


def _shared_results(tmp_path, keys, helper):
    import platform

    _, table = fence._FILTER_ARCH[platform.machine()]
    if platform.machine() in ("x86_64", "amd64"):
        nr = dict(shmget=29, semget=64, msgget=68, add_key=248, keyctl=250)
    else:
        nr = dict(shmget=194, semget=190, msgget=186, add_key=217, keyctl=219)
    nr["fanotify_init"] = table["fanotify_init"]
    ws = _workspace(tmp_path)
    out = ws / "results.json"
    code = fence.run_fenced(
        [sys.executable, "-I", "-c", AGENT_SHARED, str(out), json.dumps(nr)],
        fence.FencePolicy(workspace=str(ws), read_execute=(sys.prefix, sys.base_prefix)),
        allow_unfenced=True,
        kernel=_plan(keys),
        kernel_helper=helper,
        require_kernel=False,
        notice=lambda _m: None,
    )
    assert code == 0
    return json.loads(out.read_text())


@needs_filter
def test_filter_refuses_sysv_ipc_and_keyring(tmp_path, keys, fake_helper):
    """With a grant, on every kernel, the agent makes and uses no System V
    shared memory, semaphores or message queues and does not touch the
    kernel keyring, where other processes of the user keep secrets."""
    for mode in ("ready", "ready-net"):
        sub = tmp_path / mode
        sub.mkdir()
        got = _shared_results(sub, keys, fake_helper(mode))
        for name in ("shmget", "semget", "msgget", "add_key", "keyctl"):
            assert got[name] == errno.EPERM, (mode, name, got)
        if mode == "ready-net":
            # Without BPF LSM the filter also refuses fanotify, which could
            # report names in folders the fence does not let the agent read.
            assert got["fanotify_init"] == errno.EPERM, got


AGENT_METADATA = textwrap.dedent(
    """
    import ctypes, json, os, sys

    out, target, own, queue, mq_unlink = sys.argv[1:6]
    results = {}

    def attempt(name, fn):
        try:
            fn()
            results[name] = 0
        except OSError as exc:
            results[name] = exc.errno

    attempt("chmod", lambda: os.chmod(target, 0o666))
    attempt("chown", lambda: os.chown(target, -1, -1))
    attempt("lchown", lambda: os.lchown(target, -1, -1))
    attempt("utime", lambda: os.utime(target, (1, 1)))
    attempt("setxattr", lambda: os.setxattr(target, "user.agent", b"x"))
    attempt("removexattr", lambda: os.removexattr(target, "user.keep"))
    fd = os.open(own, os.O_RDWR)
    attempt("futimens_own", lambda: os.utime(fd, (2, 2)))
    attempt("fchmod_own", lambda: os.fchmod(fd, 0o600))
    attempt("chmod_own", lambda: os.chmod(own, 0o700))
    libc = ctypes.CDLL(None, use_errno=True)

    def mq(name, fn):
        ctypes.set_errno(0)
        results[name] = 0 if fn() >= 0 else ctypes.get_errno()

    mq("mq_open", lambda: libc.mq_open(b"/vouch-test-agent-q", 0o100 | 2, 0o600, None))
    # The system call itself: the C library turns its EPERM into EACCES.
    libc.syscall.restype = ctypes.c_long
    mq("mq_unlink", lambda: libc.syscall(ctypes.c_long(int(mq_unlink)), queue[1:].encode()))
    with open(out, "w") as f:
        json.dump(results, f)
    """
)


def _metadata_results(tmp_path, keys=None, helper=None):
    """Run AGENT_METADATA against a file outside the fence (mode 0600,
    times 1700000000, attribute user.keep) and a queue of this process's,
    and return the results and what became of them."""
    import ctypes
    import platform

    ws = _workspace(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    target = outside / "f"
    target.write_text("secret")
    os.chmod(target, 0o600)
    os.utime(target, (1700000000, 1700000000))
    try:
        os.setxattr(target, "user.keep", b"1")
        xattrs = True
    except OSError:
        xattrs = False
    own = ws / "own"
    own.write_text("mine")
    libc = ctypes.CDLL(None, use_errno=True)
    queue = "/vouch-test-q-%d" % os.getpid()
    qfd = libc.mq_open(queue.encode(), 0o100 | 2, 0o600, None)
    out = ws / "results.json"
    kwargs = {}
    if keys is not None:
        kwargs = dict(
            allow_unfenced=True,
            kernel=_plan(keys),
            kernel_helper=helper,
            require_kernel=False,
            notice=lambda _m: None,
        )
    try:
        code = fence.run_fenced(
            [
                sys.executable,
                "-I",
                "-c",
                AGENT_METADATA,
                str(out),
                str(target),
                str(own),
                queue,
                "241" if platform.machine() in ("x86_64", "amd64") else "181",
            ],
            fence.FencePolicy(workspace=str(ws), read_execute=(sys.prefix, sys.base_prefix)),
            **kwargs,
        )
        assert code == 0
        st = os.stat(target)
        after = {
            "mode": st.st_mode & 0o777,
            "mtime": int(st.st_mtime),
            "keep": (b"user.keep" in [n.encode() for n in os.listxattr(target)])
            if xattrs
            else True,
            "queue": libc.mq_open(queue.encode(), 0, 0, None) >= 0 if qfd >= 0 else True,
        }
    finally:
        libc.mq_unlink(queue.encode())
        libc.mq_unlink(b"/vouch-test-agent-q")
    return json.loads(out.read_text()), after, xattrs


METADATA_CHANGES = ("chmod", "chown", "lchown", "utime", "setxattr", "removexattr")


@needs_filter
@pytest.mark.skipif(fence.landlock_abi() == 0, reason="needs Landlock")
def test_fence_filter_keeps_owner_attributes_and_queues(tmp_path):
    """Without a grant the filter refuses what Landlock does not check and
    no build tool needs: changing a file's owner or extended attributes,
    and POSIX message queues. Changing a file's mode and times stays
    allowed, by path too, outside the fence as well: build tools, git and
    archivers need it, and the documentation says so."""
    got, after, xattrs = _metadata_results(tmp_path)
    for name in ("chown", "lchown", "setxattr", "removexattr", "mq_open", "mq_unlink"):
        if name.endswith("xattr") and not xattrs:
            continue
        assert got[name] == errno.EPERM, (name, got)
    for name in ("chmod", "utime", "chmod_own", "futimens_own", "fchmod_own"):
        assert got[name] == 0, (name, got)
    assert after["keep"] and after["queue"], after
    assert after["mode"] == 0o666 and after["mtime"] == 1, after


@needs_filter
def test_fallback_filter_keeps_metadata_and_queues(tmp_path, keys, fake_helper):
    """With a grant but no BPF security programs the same holds; with them,
    the kernel programs judge metadata changes against the grant, and the
    filter still refuses POSIX message queues."""
    got, after, xattrs = _metadata_results(tmp_path, keys, fake_helper("ready-net"))
    for name in METADATA_CHANGES + ("mq_open", "mq_unlink"):
        if name.endswith("xattr") and not xattrs:
            continue
        assert got[name] == errno.EPERM, (name, got)
    assert got["futimens_own"] == 0 and got["fchmod_own"] == 0, got
    # A mode change by path is refused inside the workspace too: the filter
    # cannot tell paths apart.
    assert got["chmod_own"] == errno.EPERM, got
    assert after == {"mode": 0o600, "mtime": 1700000000, "keep": True, "queue": True}, after
    other = tmp_path / "bpf"
    other.mkdir()
    got, after, _ = _metadata_results(other, keys, fake_helper("ready"))
    assert got["mq_open"] == errno.EPERM and got["mq_unlink"] == errno.EPERM, got
    assert after["queue"], after


@needs_filter
def test_grant_filter_refuses_owner_changes(tmp_path, keys, fake_helper):
    """In every mode, grant mode with the BPF security programs included,
    changing a file's owner or group is refused, whatever the grant's write
    rules say."""
    for mode in ("ready", "ready-net"):
        sub = tmp_path / mode
        sub.mkdir()
        got, _, _ = _metadata_results(sub, keys, fake_helper(mode))
        assert got["chown"] == errno.EPERM and got["lchown"] == errno.EPERM, (mode, got)
    program = fence._syscall_filter(False)
    assert program != fence._syscall_filter(False, grant=False)


def test_grant_without_landlock_needs_its_own_flag(tmp_path, keys, fake_helper, monkeypatch):
    """Where Landlock is unavailable, --allow-unfenced alone does not run a
    grant: the operator must also pass --grant-without-landlock, because
    nothing else may keep the agent out of the user's other processes."""
    monkeypatch.setattr(fence, "landlock_abi", lambda: 0)
    marker = tmp_path / "ws" / "marker"
    with pytest.raises(fence.FenceUnavailableError, match="--grant-without-landlock"):
        _run(tmp_path, keys, fake_helper("ready"), marker)
    assert not marker.exists()
    again = tmp_path / "again"
    again.mkdir()
    marker = again / "ws" / "marker"
    code, _ = _run(again, keys, fake_helper("ready"), marker, allow_grant_without_landlock=True)
    assert code == 0 and marker.read_text() == "ran"


def test_landlock_scopes_requested_from_abi_6():
    import struct

    assert fence._ruleset_attr(3, 0) == struct.pack("=Q", fence._handled_access(3))
    attr = fence._ruleset_attr(3, fence._LANDLOCK_SCOPE_SIGNAL)
    assert len(attr) == 24
    assert struct.unpack("=QQQ", attr) == (fence._handled_access(3), 0, 2)


def test_privileged_agent_refused(tmp_path, keys, fake_helper, monkeypatch):
    """Kernel rules cannot hold back an agent running as administrator, so a
    grant run refuses one unless the caller asks for it."""
    monkeypatch.setattr(fence, "_privilege", lambda: "as administrator (root)")
    marker = tmp_path / "ws" / "marker"
    with pytest.raises(fence.FenceError, match="administrator"):
        _run(tmp_path, keys, fake_helper("ready"), marker)
    assert not marker.exists()
    again = tmp_path / "again"
    again.mkdir()
    marker = again / "ws" / "marker"
    code, _ = _run(again, keys, fake_helper("ready"), marker, allow_privileged_agent=True)
    assert code == 0 and marker.read_text() == "ran"


def test_privilege_of_this_process():
    if os.geteuid() == 0:
        assert "administrator" in fence._privilege()
    else:
        with open("/proc/self/status") as handle:
            caps = [line for line in handle if line.startswith("CapEff:")]
        if caps and int(caps[0].split()[1], 16) == 0:
            assert fence._privilege() == ""


def test_plan_checks_grant_status(keys):
    """A revoked grant is refused, and so is one whose status cannot be read,
    unless the caller says the machine is offline."""
    from vouch.status.list import StatusList, build_status_list_entry

    url = "https://issuer.example/status/1"
    status = StatusList(status_list_id=url)
    index = status.allocate_index()
    signer = vouch.Signer.from_keypair(keys.root)
    grant = signer.sign(
        dict(INTENT, kernelScope=ROOT_SCOPE),
        credential_status=build_status_list_entry(
            status_list_credential=url, status_list_index=index
        ),
    )
    published = {"list": signer.sign_status_list(status)}

    plan = plan_kernel([grant], status_fetch=lambda u: published["list"])
    assert plan.status_checked and plan.to_dict()["statusChecked"] is True

    def unreachable(_url):
        raise OSError("no route to the status list")

    with pytest.raises(KernelRefusedError, match="does not verify"):
        plan_kernel([grant], status_fetch=unreachable)

    status.revoke(index)
    published["list"] = signer.sign_status_list(status)
    with pytest.raises(KernelRefusedError, match="revoked"):
        plan_kernel([grant], status_fetch=lambda u: published["list"])

    offline = plan_kernel([grant], check_status=False)
    assert offline.status_checked is False and offline.to_dict()["statusChecked"] is False


# ---------------------------------------------------------------------------
# The command line
# ---------------------------------------------------------------------------


def test_cli_plan_shows_rule_set_digest(tmp_path, keys, capsys):
    grant = _grant(keys.root, ROOT_SCOPE)
    path = tmp_path / "grant.json"
    path.write_text(json.dumps(grant))
    ws = _workspace(tmp_path)
    code = cli.main(
        [
            "run",
            "--workspace",
            str(ws),
            "--grant",
            str(path),
            "--grant-issuer",
            keys.root.did,
            "--plan",
            "--",
            "true",
        ]
    )
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["kernel"]["grants"][0]["ruleSetDigest"] == rule_set_digest(compile_grant(grant))
    assert out["kernel"]["issuerPinned"] is True


def test_cli_grant_needs_an_issuer(tmp_path, keys, capsys):
    """--grant without --grant-issuer is refused; --grant-any-issuer accepts a
    grant from anyone, says so, and the plan records the issuer as not
    pinned. A root grant from another issuer is refused."""
    grant = _grant(keys.root, ROOT_SCOPE)
    path = tmp_path / "grant.json"
    path.write_text(json.dumps(grant))
    ws = _workspace(tmp_path)
    base = ["run", "--workspace", str(ws), "--grant", str(path), "--plan"]
    assert cli.main(base + ["--", "true"]) == fence.EXIT_LAUNCHER_ERROR
    assert "--grant needs --grant-issuer" in capsys.readouterr().err
    assert cli.main(base + ["--grant-issuer", keys.agent.did, "--", "true"]) == (
        fence.EXIT_LAUNCHER_ERROR
    )
    assert "the grant was refused" in capsys.readouterr().err
    assert cli.main(base + ["--grant-any-issuer", "--", "true"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["kernel"]["issuerPinned"] is False
    assert "not pinned" in captured.err


def _grant_file_run(tmp_path, keys, helper, grant_dir, **kwargs):
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    rw = tmp_path / "rw"
    rw.mkdir(exist_ok=True)
    grant_dir.mkdir(parents=True, exist_ok=True)
    grant_file = grant_dir / "grant.json"
    grant_file.write_text(json.dumps(_grant(keys.root, ROOT_SCOPE)))
    marker = ws / "marker"
    code = fence.run_fenced(
        [sys.executable, "-c", "open(%r, 'w').write('ran')" % str(marker)],
        fence.FencePolicy(
            workspace=str(ws), read_write=(str(rw),), read_execute=(sys.prefix, sys.base_prefix)
        ),
        allow_unfenced=True,
        kernel=plan_kernel([_grant(keys.root, ROOT_SCOPE)], trusted_issuer=keys.root.did),
        kernel_helper=helper,
        notice=lambda _m: None,
        grant_file=str(grant_file),
        **kwargs,
    )
    return code, marker


def test_grant_file_the_agent_can_write_refused(tmp_path, keys, fake_helper):
    """A grant file in the workspace, in a read-write path, or reached
    through a symbolic link the agent can rewrite is refused before
    anything runs, since the agent could swap it for the next run."""
    for place in ("ws", "rw/deep"):
        with pytest.raises(fence.FenceError, match="grant file"):
            _grant_file_run(tmp_path, keys, fake_helper("ready"), tmp_path / place)
        assert not (tmp_path / "ws" / "marker").exists()
    # A link inside the workspace that points at a safe place: the agent
    # could point it elsewhere.
    safe = tmp_path / "safe"
    safe.mkdir()
    (tmp_path / "ws" / "link").symlink_to(safe)
    with pytest.raises(fence.FenceError, match="grant file"):
        fence.run_fenced(
            ["true"],
            fence.FencePolicy(workspace=str(tmp_path / "ws")),
            allow_unfenced=True,
            kernel=plan_kernel([_grant(keys.root, ROOT_SCOPE)], trusted_issuer=keys.root.did),
            kernel_helper=fake_helper("ready"),
            grant_file=str(tmp_path / "ws" / "link" / "grant.json"),
        )
    # A link outside the fence that points into the workspace.
    (tmp_path / "outlink").symlink_to(tmp_path / "ws")
    with pytest.raises(fence.FenceError, match="grant file"):
        fence.run_fenced(
            ["true"],
            fence.FencePolicy(workspace=str(tmp_path / "ws")),
            allow_unfenced=True,
            kernel=plan_kernel([_grant(keys.root, ROOT_SCOPE)], trusted_issuer=keys.root.did),
            kernel_helper=fake_helper("ready"),
            grant_file=str(tmp_path / "outlink" / "grant.json"),
        )


def test_grant_file_outside_or_waived_runs(tmp_path, keys, fake_helper):
    report = tmp_path / "report.json"
    code, marker = _grant_file_run(
        tmp_path, keys, fake_helper("ready"), tmp_path / "grants", report_path=str(report)
    )
    assert code == 0 and marker.read_text() == "ran"
    assert json.loads(report.read_text())["kernel"]["issuerPinned"] is True
    marker.unlink()
    code, marker = _grant_file_run(
        tmp_path, keys, fake_helper("ready"), tmp_path / "ws", allow_any_grant_issuer=True
    )
    assert code == 0 and marker.read_text() == "ran"


def _writable(path, is_dir=True, kind=fence.KIND_WORKSPACE):
    grant = fence.Grant(path=os.path.realpath(str(path)), kind=kind, is_dir=is_dir, access=0)
    return fence._Prepared(grant=grant, fd=None)


def _home_with_workspace(tmp_path):
    home = tmp_path / "home"
    ws = home / "proj"
    ws.mkdir(parents=True)
    safe = tmp_path / "etc-vouch"
    safe.mkdir()
    (safe / "g.json").write_text("{}")
    return home, ws, safe


def test_grant_file_check_follows_every_link(tmp_path):
    """Each link met while resolving the path is checked, through any number
    of hops and for links to folders as well as to files."""
    home, ws, safe = _home_with_workspace(tmp_path)
    prepared = [_writable(ws)]
    # Two hops: ~/g.json -> ~/proj/l/g.json, and ~/proj/l -> the safe folder.
    (ws / "l").symlink_to(safe)
    (home / "g.json").symlink_to(ws / "l" / "g.json")
    with pytest.raises(fence.FenceError, match="grant file"):
        fence._check_grant_file(str(home / "g.json"), prepared)
    # A folder link of the same shape, with a relative target.
    (home / "r").symlink_to("proj/l")
    with pytest.raises(fence.FenceError, match="grant file"):
        fence._check_grant_file(str(home / "r" / "g.json"), prepared)
    # A link reached through ".." after a link still resolves like the kernel.
    (home / "up").symlink_to(ws / "l")
    with pytest.raises(fence.FenceError, match="grant file"):
        fence._check_grant_file(str(home / "up" / ".." / "l" / "g.json"), prepared)
    # A link chain that never enters a writable place is fine.
    (home / "ok").symlink_to(safe)
    (home / "ok2").symlink_to(home / "ok" / "g.json")
    fence._check_grant_file(str(home / "ok2"), prepared)


def test_grant_file_check_refuses_a_hard_link(tmp_path):
    home, ws, safe = _home_with_workspace(tmp_path)
    os.link(str(safe / "g.json"), str(ws / "copy.json"))
    with pytest.raises(fence.FenceError, match="hard link"):
        fence._check_grant_file(str(safe / "g.json"), [_writable(ws)])


def test_grant_file_check_compares_identity(tmp_path):
    """A writable place seen under another name (as a bind mount shows it) is
    found by device and inode."""
    home, ws, safe = _home_with_workspace(tmp_path)
    # Make the writable grant name a path that is the safe folder itself,
    # reached by a name the walk never meets.
    alias = tmp_path / "alias"
    alias.symlink_to(safe)
    grant = fence.Grant(path=str(alias), kind=fence.KIND_READ_WRITE, is_dir=True, access=0)
    with pytest.raises(fence.FenceError, match="grant file"):
        fence._check_grant_file(str(safe / "g.json"), [fence._Prepared(grant=grant, fd=None)])
    # A file grant that is the grant file itself under another name.
    file_grant = fence.Grant(
        path=str(tmp_path / "alias" / "g.json"),
        kind=fence.KIND_READ_WRITE,
        is_dir=False,
        access=0,
    )
    with pytest.raises(fence.FenceError, match="grant file"):
        fence._check_grant_file(str(safe / "g.json"), [fence._Prepared(grant=file_grant, fd=None)])


def test_grant_file_check_usual_places_pass(tmp_path, monkeypatch):
    """A grant in the home folder above the workspace, in a sibling folder, or
    given as a relative path, passes; read-only places never count."""
    home, ws, safe = _home_with_workspace(tmp_path)
    (home / "g.json").write_text("{}")
    prepared = [_writable(ws), _writable(safe, kind=fence.KIND_READ_ONLY)]
    fence._check_grant_file(str(home / "g.json"), prepared)
    fence._check_grant_file(str(safe / "g.json"), prepared)
    monkeypatch.chdir(str(home))
    fence._check_grant_file("g.json", prepared)
    with pytest.raises(fence.FenceError, match="cannot check"):
        fence._check_grant_file(str(home / "missing.json"), prepared)


def test_grant_file_check_counts_the_grants_own_write_rules(tmp_path):
    """A grant that lets the agent write the folder its own file sits in is
    refused even when Landlock lists nothing there: the kernel enforces the
    grant's write rules, so the agent could replace the grant for the next run."""
    home, ws, safe = _home_with_workspace(tmp_path)
    (safe / "g.json").write_text("{}")
    prepared = [_writable(ws)]
    fence._check_grant_file(str(safe / "g.json"), prepared)
    with pytest.raises(fence.FenceError, match="can write"):
        fence._check_grant_file(str(safe / "g.json"), prepared, [str(safe)])
    with pytest.raises(fence.FenceError, match="can write"):
        fence._check_grant_file(str(safe / "g.json"), prepared, [str(safe / "g.json")])
    # A read-only rule, or a write rule elsewhere, leaves it alone.
    fence._check_grant_file(str(safe / "g.json"), prepared, [str(ws)])

    class _Plan:
        rule_sets = [
            {"rules": [{"kind": "file", "path": str(safe), "ops": ["read", "write"]}]},
            {
                "rules": [
                    {"kind": "file", "path": str(safe), "ops": ["read"]},
                    {"kind": "file", "path": str(ws), "ops": ["write"]},
                ]
            },
        ]

    assert fence._kernel_writable_paths(_Plan()) == [str(ws)]
    assert fence._kernel_writable_paths(None) == []


def test_grant_file_check_leaves_the_workspace_with_dotdot(tmp_path, monkeypatch):
    """From inside the workspace, ``../grants/g.json`` names a file outside it
    and passes; ``sub/../`` through a folder inside the workspace is refused,
    since the agent could replace that folder with a link."""
    home, ws, safe = _home_with_workspace(tmp_path)
    grants = home / "grants"
    grants.mkdir()
    (grants / "g.json").write_text("{}")
    (ws / "sub").mkdir()
    prepared = [_writable(ws)]
    monkeypatch.chdir(str(ws))
    fence._check_grant_file("../grants/g.json", prepared)
    with pytest.raises(fence.FenceError, match="can write"):
        fence._check_grant_file("sub/../../grants/g.json", prepared)


def test_grant_file_check_accepts_a_grant_from_a_pipe(tmp_path):
    """A grant read from an unnamed pipe (``/dev/stdin`` fed by ``cat g |``)
    has no file to replace, so it passes; a named FIFO in the workspace is
    refused like any other file there."""
    import subprocess

    home, ws, safe = _home_with_workspace(tmp_path)
    script = (
        "import sys; sys.path.insert(0, %r)\n"
        "from vouch.tools import fence\n"
        "g = fence.Grant(path=%r, kind=fence.KIND_WORKSPACE, is_dir=True, access=0)\n"
        "fence._check_grant_file('/dev/stdin', [fence._Prepared(grant=g, fd=None)])\n"
        "print('accepted')\n"
    ) % (os.path.dirname(os.path.dirname(fence.__file__)), os.path.realpath(str(ws)))
    result = subprocess.run(
        [sys.executable, "-c", script], input="{}", capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "accepted"
    fifo = ws / "g.fifo"
    os.mkfifo(str(fifo))
    with pytest.raises(fence.FenceError, match="can write"):
        fence._check_grant_file(str(fifo), [_writable(ws)])


def test_grant_file_check_refuses_a_workspace_link_to_a_pipe(tmp_path):
    """A link the agent made in the workspace that leads to a pipe is refused:
    the places walked to reach the pipe still count."""
    import subprocess

    home, ws, safe = _home_with_workspace(tmp_path)
    os.symlink("/proc/self/fd/0", str(ws / "g.json"))
    script = (
        "import sys; sys.path.insert(0, %r)\n"
        "from vouch.tools import fence\n"
        "g = fence.Grant(path=%r, kind=fence.KIND_WORKSPACE, is_dir=True, access=0)\n"
        "try:\n"
        "    fence._check_grant_file(%r, [fence._Prepared(grant=g, fd=None)])\n"
        "except fence.FenceError:\n"
        "    print('refused')\n"
        "else:\n"
        "    print('accepted')\n"
    ) % (
        os.path.dirname(os.path.dirname(fence.__file__)),
        os.path.realpath(str(ws)),
        str(ws / "g.json"),
    )
    result = subprocess.run(
        [sys.executable, "-c", script], input="{}", capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "refused"


def test_mount_table_fields_decode_every_escape():
    """Spaces, tabs, backslashes and bytes that are not UTF-8 in a mount point
    are read back exactly."""
    assert fence._mount_field(b"/mnt/a\\040b") == "/mnt/a b"
    assert fence._mount_field(b"/mnt/t\\011ab") == "/mnt/t\tab"
    assert fence._mount_field(b"/mnt/a\\134b") == "/mnt/a\\b"
    assert fence._mount_field(b"/mnt/n\xff") == os.fsdecode(b"/mnt/n\xff")


@pytest.mark.skipif(not os.path.exists("/proc/self/mountinfo"), reason="needs /proc")
def test_grant_file_check_sees_a_bind_mount_of_a_subfolder(tmp_path):
    """A folder inside the workspace bind-mounted elsewhere: a grant file
    reached through the second path is still refused."""
    import subprocess

    if not _can_bind_mount():
        pytest.skip("needs unshare -rm with bind mounts")
    ws = tmp_path / "ws"
    (ws / "sub").mkdir(parents=True)
    (ws / "sub" / "g.json").write_text("{}")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    script = (
        "import sys; sys.path.insert(0, %r)\n"
        "from vouch.tools import fence\n"
        "g = fence.Grant(path=%r, kind=fence.KIND_WORKSPACE, is_dir=True, access=0)\n"
        "try:\n"
        "    fence._check_grant_file(%r, [fence._Prepared(grant=g, fd=None)])\n"
        "except fence.FenceError:\n"
        "    print('refused')\n"
        "else:\n"
        "    print('accepted')\n"
    ) % (
        os.path.dirname(os.path.dirname(fence.__file__)),
        os.path.realpath(str(ws)),
        str(elsewhere / "g.json"),
    )
    result = subprocess.run(
        [
            "unshare",
            "-rm",
            "sh",
            "-c",
            'mount --bind "$1" "$2" && exec "$3" -c "$4"',
            "sh",
            str(ws / "sub"),
            str(elsewhere),
            sys.executable,
            script,
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "refused"


def _can_bind_mount():
    import shutil
    import subprocess

    if shutil.which("unshare") is None:
        return False
    probe = subprocess.run(
        ["unshare", "-rm", "sh", "-c", "mount --bind / /mnt 2>/dev/null || mount --bind /tmp /tmp"],
        capture_output=True,
    )
    return probe.returncode == 0


@pytest.mark.skipif(not _can_bind_mount(), reason="needs unshare -rm with bind mounts")
def test_grant_file_check_sees_a_bind_mount(tmp_path):
    """The workspace bind-mounted from another folder: a grant file in that
    folder is the same file as one in the workspace, and is refused."""
    import subprocess

    data = tmp_path / "data"
    data.mkdir()
    (data / "g.json").write_text("{}")
    ws = tmp_path / "ws"
    ws.mkdir()
    script = (
        "import os, sys; sys.path.insert(0, %r)\n"
        "from vouch.tools import fence\n"
        "g = fence.Grant(path=%r, kind=fence.KIND_WORKSPACE, is_dir=True, access=0)\n"
        "try:\n"
        "    fence._check_grant_file(%r, [fence._Prepared(grant=g, fd=None)])\n"
        "except fence.FenceError:\n"
        "    print('refused')\n"
        "else:\n"
        "    print('accepted')\n"
    ) % (os.path.dirname(os.path.dirname(fence.__file__)), str(ws), str(data / "g.json"))
    result = subprocess.run(
        [
            "unshare",
            "-rm",
            "sh",
            "-c",
            'mount --bind "$1" "$2" && exec "$3" -c "$4"',
            "sh",
            str(data),
            str(ws),
            sys.executable,
            script,
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "refused"


def test_report_says_issuer_not_pinned(tmp_path, keys, fake_helper):
    marker = tmp_path / "ws" / "marker"
    report = tmp_path / "report.json"
    code, _ = _run(tmp_path, keys, fake_helper("ready"), marker, report_path=str(report))
    assert code == 0
    assert json.loads(report.read_text())["kernel"]["issuerPinned"] is False


def test_cli_refuses_bad_grant(tmp_path, keys, capsys):
    grant = _grant(keys.root, ROOT_SCOPE)
    grant["credentialSubject"]["intent"]["kernelScope"] = []
    path = tmp_path / "grant.json"
    path.write_text(json.dumps(grant))
    ws = _workspace(tmp_path)
    code = cli.main(
        [
            "run",
            "--workspace",
            str(ws),
            "--grant",
            str(path),
            "--grant-issuer",
            keys.root.did,
            "--plan",
            "--",
            "true",
        ]
    )
    assert code == fence.EXIT_LAUNCHER_ERROR
    assert "the grant was refused" in capsys.readouterr().err


def test_cli_audit_needs_grant(tmp_path, capsys):
    ws = _workspace(tmp_path)
    code = cli.main(
        ["run", "--workspace", str(ws), "--audit", str(tmp_path / "a.jsonl"), "--", "true"]
    )
    assert code == fence.EXIT_LAUNCHER_ERROR
    assert "need --grant" in capsys.readouterr().err
    for flag in (
        "--kernel-optional",
        "--grant-offline",
        "--allow-privileged-agent",
        "--grant-without-landlock",
        "--grant-any-issuer",
    ):
        code = cli.main(["run", "--workspace", str(ws), flag, "--", "true"])
        assert code == fence.EXIT_LAUNCHER_ERROR
    code = cli.main(["run", "--workspace", str(ws), "--grant-issuer", "did:key:z6Mk", "--", "true"])
    assert code == fence.EXIT_LAUNCHER_ERROR


# ---------------------------------------------------------------------------
# End to end, as administrator, with the real helper (CI only)
# ---------------------------------------------------------------------------

e2e = pytest.mark.skipif(
    os.environ.get("VOUCH_EBPF_E2E") != "1" or os.geteuid() == 0,
    reason=(
        "needs VOUCH_EBPF_E2E=1, an ordinary user, and VOUCH_EBPF_HELPER naming the "
        "helper through sudo (the agent never runs as administrator)"
    ),
)


AGENT = textwrap.dedent(
    """
    import json, socket, sys

    ws, secret, outside, allowed, denied, bus = sys.argv[1:7]
    results = {}

    def attempt(name, fn):
        try:
            fn()
            results[name] = 0
        except OSError as exc:
            results[name] = exc.errno

    def write_new():
        with open(outside + "/new", "w") as f:
            f.write("x")

    def connect(port):
        with socket.create_connection(("127.0.0.1", int(port)), timeout=5):
            pass

    attempt("read_secret", lambda: open(secret).read())
    attempt("write_outside", write_new)
    attempt("connect_allowed", lambda: connect(allowed))
    attempt("connect_denied", lambda: connect(denied))

    def unix_connect():
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(bus)

    attempt("unix_connect", unix_connect)
    with open(ws + "/results.json", "w") as f:
        json.dump(results, f)
    """
)


def _listener():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    return server, server.getsockname()[1]


@e2e
def test_kernel_end_to_end(tmp_path, keys):
    """The real helper through sudo, the launcher and agent as an ordinary
    user. Connection rules and the refusal of local sockets are checked on
    any kernel; file rules where the kernel runs BPF security programs."""
    helper = find_helper()
    assert helper, "vouch-ebpf is not on PATH"
    ws = _workspace(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret"
    secret.write_text("s")
    agent = tmp_path / "agent.py"
    agent.write_text(AGENT)
    allowed_server, allowed = _listener()
    denied_server, denied = _listener()
    bus = tmp_path / "bus.sock"
    bus_server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    bus_server.bind(str(bus))
    bus_server.listen(1)
    python = os.path.realpath(sys.executable)
    reads = {"/usr", "/lib", "/lib64", "/etc", "/dev/null", str(agent)}
    reads |= {os.path.realpath(p) for p in (sys.prefix, sys.base_prefix, sys.exec_prefix)}
    reads.add(os.path.dirname(os.path.dirname(python)))
    scope = [
        {"kind": "file", "path": p, "ops": ["read"]} for p in sorted(reads) if os.path.exists(p)
    ]
    scope.append({"kind": "file", "path": str(ws), "ops": ["read", "write"]})
    scope.append({"kind": "connect", "host": "127.0.0.1", "port": allowed})
    plan = plan_kernel([_grant(keys.root, scope)])
    audit = tmp_path / "audit.jsonl"
    report = tmp_path / "report.json"
    try:
        code = fence.run_fenced(
            [
                python,
                "-I",
                "-S",
                str(agent),
                str(ws),
                str(secret),
                str(outside),
                str(allowed),
                str(denied),
                str(bus),
            ],
            fence.FencePolicy(
                workspace=str(ws),
                read_only=(str(outside), str(agent)),
                read_execute=tuple(sorted(reads - {"/dev/null"})),
            ),
            kernel=plan,
            kernel_helper=helper,
            audit_path=str(audit),
            report_path=str(report),
            # CI runners' kernels may not run BPF LSM; the report says which.
            require_kernel=False,
        )
    finally:
        allowed_server.close()
        denied_server.close()
        bus_server.close()
    assert code == 0
    results = json.loads((ws / "results.json").read_text())
    kernel = json.loads(report.read_text())["kernel"]
    assert kernel["enforced"] is True and kernel["network"] == "on"
    assert results["connect_allowed"] == 0
    assert results["connect_denied"] == errno.EPERM
    assert results["unix_connect"] == errno.EPERM
    lines = [json.loads(line) for line in audit.read_text().splitlines()]
    assert lines[0]["kernelEnforcement"] == "on"
    denied_objects = {ev.get("object") for ev in lines if ev.get("decision") == "deny"}
    assert "127.0.0.1:%d" % denied in denied_objects
    if kernel["files"] == "on":
        # Landlock lets the agent read `outside` (it is listed read-only);
        # the grant does not, and the kernel programs refuse it.
        assert results["read_secret"] == errno.EPERM
        # Landlock refuses this write first (EACCES) where it runs before BPF.
        assert results["write_outside"] in (errno.EPERM, errno.EACCES)
        assert not (outside / "new").exists()
        assert str(secret) in denied_objects


# ---------------------------------------------------------------------------
# The two-of-three breaker
# ---------------------------------------------------------------------------

BREAKER_SCOPE = [
    {"kind": "file", "path": "/srv/secret", "ops": ["read"], "labels": ["private_data"]},
    {"kind": "file", "path": "/srv/project", "ops": ["read", "write"], "labels": []},
    {"kind": "connect", "host": "127.0.0.1", "port": 8443},
]


def test_plan_breaker_on_only_with_labels(keys):
    assert not _plan(keys).breaker
    plan = plan_kernel([_grant(keys.root, BREAKER_SCOPE)], breaker_start=["exfiltration"])
    assert plan.breaker and plan.breaker_start == ["exfiltration"]
    assert plan.to_dict()["breaker"] is True


def test_plan_breaker_start_checked(keys):
    with pytest.raises(KernelRefusedError, match="all three"):
        plan_kernel(
            [_grant(keys.root, BREAKER_SCOPE)],
            breaker_start=["private_data", "untrusted_input", "exfiltration"],
        )
    with pytest.raises(KernelRefusedError, match="not a breaker label"):
        plan_kernel([_grant(keys.root, BREAKER_SCOPE)], breaker_start=["secret"])


def test_plan_breaker_needs_labels_on_every_writable_entry(keys):
    """A grant in the chain that has no labels of its own still may not leave
    a writable place unlabeled once the tree's breaker is on."""
    root = _grant(
        keys.root,
        [
            {"kind": "file", "path": "/srv/project", "ops": ["read", "write"]},
            {"kind": "connect", "host": "127.0.0.1", "port": 8443},
        ],
        delegatee=keys.agent.did,
    )
    child = _grant(
        keys.agent,
        [
            {
                "kind": "file",
                "path": "/srv/project/secret",
                "ops": ["read"],
                "labels": ["private_data"],
            }
        ],
        delegatee=keys.sub.did,
        parent=root,
    )
    with pytest.raises(
        KernelRefusedError, match="grant 1: kernelScope entry 1: with labels in use"
    ):
        plan_kernel([root, child])


def test_stdio_labels(tmp_path):
    from vouch.tools.kernel_enforce import stdio_labels

    rule_sets = [compile_grant({"credentialSubject": {"intent": {"kernelScope": BREAKER_SCOPE}}})]
    null = os.open(os.devnull, os.O_RDWR)
    read_end, write_end = os.pipe()
    left, right = socket.socketpair()
    secret_dir = tmp_path / "srv" / "secret"
    secret_dir.mkdir(parents=True)
    try:
        assert stdio_labels(rule_sets, (null,)) == []
        assert stdio_labels(rule_sets, (read_end,)) == ["untrusted_input"]
        assert stdio_labels(rule_sets, (write_end,)) == ["exfiltration"]
        assert stdio_labels(rule_sets, (left.fileno(),)) == ["exfiltration", "untrusted_input"]
        assert stdio_labels(rule_sets, (999,)) == []
        # A file takes the labels of its path too.
        path = str(secret_dir / "out")
        private_rules = [
            compile_grant(
                {
                    "credentialSubject": {
                        "intent": {
                            "kernelScope": [
                                {
                                    "kind": "file",
                                    "path": str(secret_dir),
                                    "ops": ["read"],
                                    "labels": ["private_data"],
                                }
                            ]
                        }
                    }
                }
            )
        ]
        fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
        try:
            assert stdio_labels(private_rules, (fd,)) == ["exfiltration", "private_data"]
        finally:
            os.close(fd)
    finally:
        for fd in (null, read_end, write_end):
            os.close(fd)
        left.close()
        right.close()


def _private_rules(folder):
    scope = [{"kind": "file", "path": str(folder), "ops": ["read"], "labels": ["private_data"]}]
    return [compile_grant({"credentialSubject": {"intent": {"kernelScope": scope}}})]


def test_a_handed_in_file_counts_the_labels_of_its_path(tmp_path):
    """``vouch run ... < /data/customers.csv``: the file is judged as the
    kernel would judge opening it, so a labeled one counts private_data."""
    from vouch.tools.kernel_enforce import stdio_streams

    data = tmp_path / "data"
    data.mkdir()
    csv = data / "customers.csv"
    csv.write_text("x")
    other = tmp_path / "other.txt"
    other.write_text("x")
    rules = _private_rules(data)
    fd = os.open(str(csv), os.O_RDONLY)
    plain = os.open(str(other), os.O_RDONLY)
    try:
        [entry] = stdio_streams(rules, (fd,))
        assert entry["labels"] == ["private_data", "untrusted_input"]
        assert entry["path"] == str(csv) and str(csv) in entry["what"]
        # A path no grant reaches: the kernel would refuse to open it, so it
        # counts as private data, and the start line says why.
        [entry] = stdio_streams(rules, (plain,))
        assert entry["labels"] == ["private_data", "untrusted_input"]
        assert "no grant reaches this path, so it counts as private data" in entry["what"]
        # Reached by one grant of the chain and not the other: the same.
        wide = _private_rules(tmp_path)
        [entry] = stdio_streams(wide + rules, (plain,))
        assert entry["labels"] == ["private_data", "untrusted_input"]
        assert "not every grant of the chain reaches this path" in entry["what"]
        # Reached, without labels: only untrusted_input.
        open_scope = [{"kind": "file", "path": str(tmp_path), "ops": ["read"], "labels": []}]
        reached = [compile_grant({"credentialSubject": {"intent": {"kernelScope": open_scope}}})]
        [entry] = stdio_streams(reached, (plain,))
        assert entry["labels"] == ["untrusted_input"] and "counts as private" not in entry["what"]
    finally:
        os.close(fd)
        os.close(plain)


@pytest.mark.parametrize(
    "how", ["deleted", "second name", "moved", "leads elsewhere", "out of view"]
)
def test_a_handed_in_file_that_cant_be_judged_counts_private_data(tmp_path, how, monkeypatch):
    """A file that can't be tied to the one path it has now counts
    private_data, whatever the rules say about where it seems to be."""
    from vouch.tools.kernel_enforce import stdio_streams

    data = tmp_path / "data"
    data.mkdir()
    path = tmp_path / "plain.txt"  # outside the labeled folder
    path.write_text("x")
    fd = os.open(str(path), os.O_RDONLY)
    try:
        if how == "deleted":
            path.unlink()
        elif how == "second name":
            os.link(str(path), str(data / "hidden.txt"))
        elif how == "moved":
            # Its path now is inside the labeled folder, which is what counts.
            os.rename(str(path), str(data / "moved.txt"))
        else:
            # Another mount over the path, or one this process can't see,
            # shows up as a path that leads elsewhere or nowhere.
            other = tmp_path / "other.txt"
            other.write_text("y")
            shown = str(other) if how == "leads elsewhere" else "/no/such/mount/plain.txt"
            real = os.readlink
            monkeypatch.setattr(
                os, "readlink", lambda p: shown if p == "/proc/self/fd/%d" % fd else real(p)
            )
        [entry] = stdio_streams(_private_rules(data), (fd,))
        assert "private_data" in entry["labels"] and "untrusted_input" in entry["labels"]
        if how != "moved":
            assert "path" not in entry and entry["what"].startswith("a file that ")
    finally:
        os.close(fd)


def test_a_handed_in_folder_is_judged_by_its_path(tmp_path):
    """A folder as a stream lets the agent list its names, so it is judged
    like a file: the labels of its path, and private_data when no grant
    reaches it."""
    from vouch.tools.kernel_enforce import stdio_streams

    data = tmp_path / "data"
    data.mkdir()
    (data / "inner").mkdir()  # a folder has more than one link; that's fine
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    fd = os.open(str(data), os.O_RDONLY | os.O_DIRECTORY)
    other = os.open(str(elsewhere), os.O_RDONLY | os.O_DIRECTORY)
    try:
        [entry] = stdio_streams(_private_rules(data), (fd,))
        assert entry["labels"] == ["private_data", "untrusted_input"]
        assert entry["what"] == "the folder %r" % str(data)
        [entry] = stdio_streams(_private_rules(data), (other,))
        assert entry["labels"] == ["private_data", "untrusted_input"]
        assert entry["what"].startswith("the folder ") and "no grant reaches" in entry["what"]
    finally:
        os.close(fd)
        os.close(other)


def test_a_handed_in_device_is_judged_by_its_path(tmp_path):
    from vouch.tools.kernel_enforce import stdio_streams

    fd = os.open("/dev/zero", os.O_RDONLY)
    try:
        [entry] = stdio_streams(_private_rules(tmp_path), (fd,))
        assert entry["labels"] == ["private_data", "untrusted_input"]
        assert (
            entry["what"].startswith("the device '/dev/zero'")
            and "no grant reaches" in entry["what"]
        )
        scope = [{"kind": "file", "path": "/dev/zero", "ops": ["read"], "labels": []}]
        reached = [compile_grant({"credentialSubject": {"intent": {"kernelScope": scope}}})]
        [entry] = stdio_streams(reached, (fd,))
        assert entry["labels"] == ["untrusted_input"]
    finally:
        os.close(fd)


@pytest.mark.parametrize(
    "size, where, looks",
    [(10, "tmpdir", True), (10, "/tmp", True), (10, "other", False), (2 << 20, "tmpdir", False)],
)
def test_a_deleted_here_document_is_named(tmp_path, monkeypatch, size, where, looks):
    """bash and zsh hand a here-string or here-document in as a deleted
    temporary file. It still counts as private_data, and the start line
    says what it most likely is and how to say what it carries."""
    import tempfile

    from vouch.tools.kernel_enforce import stdio_streams

    tmpdir = tmp_path / "shtmp"
    tmpdir.mkdir()
    monkeypatch.setenv("TMPDIR", str(tmpdir))
    if where == "tmpdir":
        folder = str(tmpdir)
    elif where == "/tmp":
        folder = "/tmp"
    else:
        folder = str(tmp_path)
    handle, path = tempfile.mkstemp(dir=folder, prefix="sh-thd.")
    try:
        os.write(handle, b"x" * size)
        os.unlink(path)
        [entry] = stdio_streams(_private_rules(tmp_path / "data"), (handle,))
        assert "private_data" in entry["labels"]
        assert ("here-string or here-document" in entry["what"]) is looks
        if looks:
            assert "--breaker-start" in entry["what"]
    finally:
        os.close(handle)


def test_handed_in_pipes_sockets_and_terminals_keep_their_rule(tmp_path):
    from vouch.tools.kernel_enforce import describe_streams, stdio_streams

    read_end, write_end = os.pipe()
    left, right = socket.socketpair()
    null = os.open(os.devnull, os.O_RDWR)
    try:
        got = stdio_streams(_private_rules(tmp_path), (read_end, left.fileno(), null, write_end))
        assert [e["labels"] for e in got] == [
            ["untrusted_input"],
            ["exfiltration", "untrusted_input"],
            [],
            ["exfiltration"],
        ]
        said = describe_streams(got)
        assert (
            "is a pipe (untrusted_input)" in said
            and "is a socket (exfiltration, untrusted_input)" in said
        )
        assert "is /dev/null (nothing)" in said
    finally:
        for fd in (read_end, write_end, null):
            os.close(fd)
        left.close()
        right.close()


def test_all_three_from_the_streams_names_them(tmp_path, keys, monkeypatch):
    from vouch.tools import kernel_enforce

    streams = [
        {
            "fd": 0,
            "name": "standard input",
            "what": "the file '/data/c.csv'",
            "labels": ["private_data", "untrusted_input"],
        },
        {"fd": 1, "name": "standard output", "what": "a pipe", "labels": ["exfiltration"]},
    ]
    monkeypatch.setattr(kernel_enforce, "stdio_streams", lambda rule_sets: streams)
    plan = plan_kernel([_grant(keys.root, BREAKER_SCOPE)])
    with pytest.raises(KernelRefusedError, match="standard input is the file '/data/c.csv'"):
        kernel_enforce.KernelSession.start(plan, ["/bin/true"])


def test_breaker_start_goes_to_the_helper_and_the_report(tmp_path, keys, fake_helper):
    marker = tmp_path / "ws" / "marker"
    audit = tmp_path / "audit.jsonl"
    report = tmp_path / "report.json"
    plan = plan_kernel([_grant(keys.root, BREAKER_SCOPE)], breaker_start=[])
    ws = _workspace(tmp_path)
    policy = fence.FencePolicy(workspace=str(ws), read_execute=(sys.prefix, sys.base_prefix))
    code = fence.run_fenced(
        [sys.executable, "-c", "open('%s', 'w').write('ran')" % marker],
        policy,
        allow_unfenced=True,
        kernel=plan,
        kernel_helper=fake_helper("ready"),
        audit_path=str(audit),
        report_path=str(report),
        notice=lambda _m: None,
    )
    assert code == 0 and marker.read_text() == "ran"
    log = [json.loads(line) for line in fake_helper.log.read_text().splitlines()]
    assert log[0]["request"]["breakerStart"] == []
    status = json.loads(audit.read_text().splitlines()[0])
    assert status["breaker"] == "on" and status["breakerStart"] == []
    kernel = json.loads(report.read_text())["kernel"]
    assert kernel["breaker"] == {"state": ["private_data"], "start": [], "trips": 1}


def test_breaker_warnings_are_told_and_the_run_starts(tmp_path, keys, fake_helper):
    marker = tmp_path / "ws" / "marker"
    plan = plan_kernel([_grant(keys.root, BREAKER_SCOPE)], breaker_start=[])
    ws = _workspace(tmp_path)
    policy = fence.FencePolicy(workspace=str(ws), read_execute=(sys.prefix, sys.base_prefix))
    told = []
    code = fence.run_fenced(
        [sys.executable, "-c", "open('%s', 'w').write('ran')" % marker],
        policy,
        allow_unfenced=True,
        kernel=plan,
        kernel_helper=fake_helper("warn"),
        notice=told.append,
    )
    assert code == 0 and marker.read_text() == "ran"
    assert any("lead outside it" in m for m in told)


AGENT_CORE = textwrap.dedent(
    """
    import resource, sys

    core = resource.RLIMIT_CORE
    tries = []
    for fn in (lambda: resource.setrlimit(core, (0, 1)), lambda: resource.prlimit(0, core, (0, 0))):
        try:
            fn()
            tries.append("set")
        except (OSError, ValueError):
            # Python reports a refused setrlimit as ValueError.
            tries.append("refused")
    open(sys.argv[1], "w").write(repr((resource.getrlimit(core), tries)))
    """
)


@needs_filter
@pytest.mark.parametrize("mode", ["ready", "ready-net"])
def test_breaker_core_dumps_off(tmp_path, keys, fake_helper, mode):
    """A breaker run starts the agent with a core dump limit of one byte,
    and the agent cannot change it, with or without BPF LSM."""
    out = tmp_path / "ws" / "limit"
    plan = plan_kernel([_grant(keys.root, BREAKER_SCOPE)], breaker_start=[])
    ws = _workspace(tmp_path)
    policy = fence.FencePolicy(workspace=str(ws), read_execute=(sys.prefix, sys.base_prefix))
    code = fence.run_fenced(
        [sys.executable, "-c", AGENT_CORE, str(out)],
        policy,
        allow_unfenced=True,
        kernel=plan,
        kernel_helper=fake_helper(mode),
        require_kernel=False,
        notice=lambda _m: None,
    )
    assert code == 0
    assert out.read_text() == repr(((1, 1), ["refused", "refused"]))


def test_breaker_refused_by_a_helper_that_does_not_run_it(tmp_path, keys, fake_helper):
    plan = plan_kernel([_grant(keys.root, BREAKER_SCOPE)], breaker_start=[])
    ws = _workspace(tmp_path)
    policy = fence.FencePolicy(workspace=str(ws), read_execute=(sys.prefix, sys.base_prefix))
    with pytest.raises(fence.FenceUnavailableError, match="two-of-three breaker"):
        fence.run_fenced(
            [sys.executable, "-c", "pass"],
            policy,
            allow_unfenced=True,
            kernel=plan,
            kernel_helper=fake_helper("no-breaker"),
            notice=lambda _m: None,
        )


def test_cli_breaker_start_parsing():
    from vouch.cli import _breaker_start

    assert _breaker_start(None) is None
    assert _breaker_start("none") == []
    assert _breaker_start("exfiltration, untrusted_input") == ["exfiltration", "untrusted_input"]


def _breaker_run(tmp_path, keys, helper, start=(), **kwargs):
    tmp_path.mkdir(parents=True, exist_ok=True)
    plan = plan_kernel(
        [_grant(keys.root, BREAKER_SCOPE)],
        breaker_start=None if start is None else list(start),
    )
    ws = _workspace(tmp_path)
    policy = fence.FencePolicy(workspace=str(ws), read_execute=(sys.prefix, sys.base_prefix))
    notices = []
    code = fence.run_fenced(
        [sys.executable, "-c", "pass"],
        policy,
        allow_unfenced=True,
        kernel=plan,
        kernel_helper=helper,
        notice=notices.append,
        **kwargs,
    )
    return code, notices


def test_breaker_trip_is_explained(tmp_path, keys, fake_helper):
    """The agent only sees "operation not permitted"; the operator is told
    which label was refused, what the tree held and what to change."""
    code, notices = _breaker_run(tmp_path, keys, fake_helper("trip"))
    assert code == 0
    [said] = [n for n in notices if "two-of-three breaker refused" in n]
    assert "would have added exfiltration" in said
    assert "already held (private_data, untrusted_input)" in said
    assert "split the job into two runs" in said


def test_breaker_start_from_the_streams_is_said(tmp_path, keys, fake_helper, monkeypatch):
    from vouch.tools import kernel_enforce

    stdout = {"fd": 1, "name": "standard output", "what": "a pipe", "labels": ["exfiltration"]}
    terminal = {"fd": 0, "name": "standard input", "what": "a terminal", "labels": []}
    monkeypatch.setattr(kernel_enforce, "stdio_streams", lambda rule_sets: [terminal, stdout])
    code, notices = _breaker_run(tmp_path, keys, fake_helper("ready"), start=None)
    assert code == 0
    assert any(
        "counts exfiltration from the start" in n
        and "standard input is a terminal (nothing); standard output is a pipe (exfiltration)" in n
        and "--breaker-start none" in n
        for n in notices
    )
    log = [json.loads(line) for line in fake_helper.log.read_text().splitlines()]
    assert log[0]["request"]["breakerStart"] == ["exfiltration"]
    # Nothing counted: the terminal counts as nothing, and the notice says
    # what to do when a program drives it.
    monkeypatch.setattr(kernel_enforce, "stdio_streams", lambda rule_sets: [terminal])
    code, notices = _breaker_run(tmp_path / "c", keys, fake_helper("ready"), start=None)
    assert any(
        "counts nothing from the start (standard input is a terminal (nothing))" in n
        and "--breaker-start untrusted_input,exfiltration" in n
        for n in notices
    )
    # A start given on the command line is not repeated back.
    code, notices = _breaker_run(tmp_path / "b", keys, fake_helper("ready"), start=["exfiltration"])
    assert not any("from the start" in n for n in notices)


def test_breaker_without_bpf_lsm_refuses_to_start(tmp_path, keys, fake_helper):
    """File labels need BPF LSM: the helper answers off, and the run stops,
    or with --kernel-optional runs and says the breaker is off."""
    with pytest.raises(fence.FenceUnavailableError, match="kernel enforcement is off"):
        _breaker_run(tmp_path, keys, fake_helper("off"))
    code, notices = _breaker_run(tmp_path / "b", keys, fake_helper("off"), require_kernel=False)
    assert code == 0
    assert any("two-of-three breaker is off too" in n for n in notices)
