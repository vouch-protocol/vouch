"""``vouch job`` end to end: a prompt becomes a card, the owner's key signs it,
the agent runs under it with its own fresh identity, limits stop at their
number, a call off the card is refused before it is signed, an ask-first call
files a request, and ``vouch job approve`` lets that one call go once.

On Linux with Landlock the agent runs inside the fence: it has its own key
and the card, the tools are guarded by a server outside the fence, and it
can reach neither your key store nor the counters, nor approve its own
request. Without the fence, a plain owner key needs ``--unlocked-owner-key``.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

from vouch import cli
from vouch.cli import _job
from vouch.keys import KeyManager
from vouch.tools import fence

DATA = Path(__file__).resolve().parent / "data" / "job"
REPO = Path(__file__).resolve().parent.parent
PASS = "pass phrase one"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    keys = str(tmp_path / ".vouch" / "keys")
    orig_init = KeyManager.__init__
    monkeypatch.setattr(KeyManager, "__init__", lambda self, key_dir=keys: orig_init(self, keys))
    for name in ("VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT", "VOUCH_KEY_PASSPHRASE"):
        monkeypatch.delenv(name, raising=False)
    # A lock kept in the OS vault is no passphrase: the agent runs as you and
    # could open it. VOUCH_VAULT=none makes vouch init use VOUCH_KEY_PASSPHRASE.
    monkeypatch.setenv("VOUCH_VAULT", "none")
    return tmp_path


def _init(monkeypatch: Any, *flags: str) -> Optional[str]:
    """``vouch init``, then the owner's ML-DSA public key handed to agent.py
    in JOB_OWNER_MLDSA_KEY, for its guard to pin. Returns the key, or None
    for an owner with an Ed25519 key alone (a test about something else)."""
    assert cli.main(["init", "--yes", *flags]) == 0
    owner = KeyManager().list_identities()[0]["did"]
    passphrase = None if "--no-passphrase" in flags else PASS
    key = KeyManager().post_quantum_public_key(owner, passphrase)
    if key is None:
        monkeypatch.delenv("JOB_OWNER_MLDSA_KEY", raising=False)
    else:
        monkeypatch.setenv("JOB_OWNER_MLDSA_KEY", key)
    return key


def _python_paths() -> list:
    """The folders this Python imports from, the test's own aside."""
    return [p for p in sys.path if p and os.path.isdir(p) and not p.startswith(str(REPO))]


def _vouch(
    home: Path, *argv: str, stdin: str = "", cwd: Optional[Path] = None
) -> subprocess.CompletedProcess:
    # The fence starts the interpreter itself, not a virtual environment's
    # link to it, so the environment's packages are named here.
    env = {
        **os.environ,
        "HOME": str(home),
        "VOUCH_DIR": str(home / ".vouch"),
        "VOUCH_KEY_PASSPHRASE": PASS,
        "PYTHONPATH": os.pathsep.join([str(REPO), *_python_paths()]),
    }
    for name in ("VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT"):
        env.pop(name, None)
    return subprocess.run(
        [sys.executable, "-m", "vouch.cli", *argv],
        input=stdin,
        capture_output=True,
        text=True,
        env=env,
        cwd=str(cwd or DATA),
        timeout=120,
    )


def _start(home: Path, *extra: str) -> subprocess.CompletedProcess:
    return _vouch(
        home,
        "job",
        "Look up 2 customers and email Asha",
        "--tools",
        "tools.json",
        "--contacts",
        "contacts.json",
        "--target",
        "acme-dev",
        *extra,
        "--",
        sys.executable,
        "agent.py",
    )


def _unfenced(monkeypatch, home: Path, *answers: str) -> list:
    """Run ``vouch job`` in this process, as on a computer with no fence. The
    passphrase is typed (never read from the environment there), and each
    question is answered from ``answers``. Returns the passphrase prompts."""
    monkeypatch.setattr(_job, "_can_fence", lambda: False)
    monkeypatch.chdir(DATA)
    monkeypatch.setenv("PYTHONPATH", str(REPO))
    asked: list = []
    monkeypatch.setattr(_job.getpass, "getpass", lambda prompt="": asked.append(prompt) or PASS)
    replies = iter(answers)
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(replies))
    return asked


ARGS = [
    "job",
    "Look up 2 customers and email Asha",
    "--tools",
    "tools.json",
    "--contacts",
    "contacts.json",
    "--target",
    "acme-dev",
]


@pytest.mark.post_quantum_default
def test_a_job_runs_under_its_card_and_an_approval_lets_one_call_go(home, monkeypatch, capfd):
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASS)
    assert _init(monkeypatch) is not None
    asked = _unfenced(monkeypatch, home, "y", "y")
    capfd.readouterr()
    assert cli.main([*ARGS, "--", sys.executable, "agent.py"]) == 0
    # Unfenced, the passphrase in the environment is not used: it is asked for.
    assert len(asked) == 1
    out = capfd.readouterr().out
    assert "Fence: off. Your agent's own code could reach anything you can." in out
    assert "only the fence makes them hold" in out
    assert "2 different customers" in out and "1, only to asha@acme.com" in out
    assert "found C1" in out and "found C2" in out
    assert "Stopped: 2 of 2 customers used. Ask the owner for more." in out
    assert "sent to asha@acme.com" in out
    assert out.count("sent to") == 1
    assert "outside the job card: 'to' is not the value on the job card" in out
    assert "Waiting: 'deploy' needs the owner's yes first" in out
    # The screen says which calls the card holds for, and the end of the run
    # what the guards checked.
    assert "Checked: each call that goes through a guard" in out
    shown = _vouch(home, "job")
    out = shown.stdout
    assert "deploy: 1 call from 1 agent waits for you, because it needs your yes." in out, out
    assert "Say yes to its first with: vouch job approve 3" in out, out
    # What asks first comes before the full lines.
    assert out.index("deploy: 1 call") < out.index("crm_lookup: 1 call"), out
    assert (
        "crm_lookup: 1 call from 1 agent waits for you, because its limit of 2 is reached." in out
    ), out
    assert "Say yes to its first with: vouch job approve 1" in out, out
    assert "crm_lookup: 2 of 2 customers used" in shown.stdout, shown.stdout
    assert "family: the agent and 0 helpers, 0 levels deep" in shown.stdout, shown.stdout
    capfd.readouterr()
    assert cli.main(["job", "approve", "3"]) == 0
    approved = capfd.readouterr().out
    assert len(asked) == 2
    assert '"env": "prod"' in approved and "Approved request 3, once." in approved
    assert "deploy at acme-dev" in approved
    assert "request 3 (approved): deploy" in _vouch(home, "job").stdout


def test_without_the_fence_a_plain_owner_key_needs_the_flag_and_no_signs_nothing(
    home, monkeypatch, capfd
):
    assert cli.main(["init", "--yes", "--no-passphrase"]) == 0
    _unfenced(monkeypatch, home, "n")
    with pytest.raises(SystemExit) as refused:
        cli.main([*ARGS, "--", sys.executable, "agent.py"])
    assert "is not locked with a passphrase" in str(refused.value)
    assert "cannot fence the agent" in str(refused.value)
    capfd.readouterr()
    said_no = cli.main(
        ["job", "Look up 2 customers", "--tools", "tools.json", "--unlocked-owner-key", "--"]
        + [sys.executable, "agent.py"]
    )
    assert said_no == 1
    seen = capfd.readouterr()
    assert "Your key is not locked" in seen.out
    assert "nothing was signed" in seen.err
    assert not (home / ".vouch" / "jobs").exists() or not list((home / ".vouch" / "jobs").iterdir())


def test_change_opens_the_card_text_and_shows_the_screen_again(home, monkeypatch, capfd):
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASS)
    _init(monkeypatch)
    editor = home / "editor.py"
    editor.write_text(
        "import sys\n"
        "p = sys.argv[1]\n"
        "t = open(p).read().replace('max: 2', 'max: 1')\n"
        "open(p, 'w').write(t)\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("EDITOR", f"{sys.executable} {editor}")
    _unfenced(monkeypatch, home, "c", "n")
    capfd.readouterr()
    assert cli.main([*ARGS, "--", sys.executable, "agent.py"]) == 1
    out = capfd.readouterr().out
    assert out.count("JOB CARD") == 2
    assert "2 different customers" in out and "1 different customer" in out


@pytest.mark.post_quantum_default
def test_revoking_the_card_file_stops_every_call_under_the_card(home, monkeypatch, capfd):
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASS)
    _init(monkeypatch)
    _unfenced(monkeypatch, home, "y")
    assert cli.main([*ARGS, "--", sys.executable, "agent.py"]) == 0
    said = capfd.readouterr().err
    assert "vouch revoke " in said
    # A new identity has an ML-DSA part: the card carries both signatures.
    assert "the card carries two signatures, Ed25519 and ML-DSA," in said
    folder = next((home / ".vouch" / "jobs").iterdir())
    card = json.loads((folder / "card.json").read_text("utf-8"))
    assert [p["cryptosuite"] for p in card["proof"]] == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    # The pin the owner gives guards: the card's own key, under the owner's DID.
    assert "Give each guard this pin, under trust.keys" in said
    pin = json.loads(
        "{"
        + said.split("requirePostQuantumJobCards there to refuse cards with no pin:\n")[1]
        .split("\n")[0]
        .strip()
        + "}"
    )
    assert pin == {
        card["issuer"]: {
            "ed25519": card["issuer"][len("did:key:") :],
            "mldsa": card["credentialSubject"]["intent"]["policy"]["job"]["mldsaPublicKey"],
        }
    }
    stopped = _vouch(home, "revoke", str(folder / "card.json"))
    assert stopped.returncode == 0, stopped.stderr
    assert f"Stopped the job {folder.name}" in stopped.stdout
    assert "(stopped)" in _vouch(home, "job").stdout
    # There is no separate stop word, and no --yes.
    assert _vouch(home, "job", "stop", folder.name).returncode != 0
    assert "unrecognized arguments: --yes" in _vouch(home, *ARGS, "--yes").stderr


def test_the_agent_gets_none_of_your_secret_settings(home, monkeypatch, capfd):
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASS)
    _init(monkeypatch)
    _unfenced(monkeypatch, home, "y")
    monkeypatch.setenv("VOUCH_REPLAY_STORE", "redis://user:secret@db")
    monkeypatch.setenv("VOUCH_API_TOKEN", "tok")
    monkeypatch.setenv("VOUCH_DEMO_SEED", "seed")
    probe = home / "env_agent.py"
    probe.write_text(
        "import os\n"
        "for n in ('VOUCH_KEY_PASSPHRASE', 'VOUCH_REPLAY_STORE', 'VOUCH_API_TOKEN',"
        " 'VOUCH_DEMO_SEED', 'VOUCH_KEY', 'VOUCH_GRANT'):\n"
        "    print(n, 'SET' if os.environ.get(n) else 'UNSET')\n",
        encoding="utf-8",
    )
    capfd.readouterr()
    assert cli.main([*ARGS, "--", sys.executable, str(probe)]) == 0
    out = capfd.readouterr().out
    for name in (
        "VOUCH_KEY_PASSPHRASE",
        "VOUCH_REPLAY_STORE",
        "VOUCH_API_TOKEN",
        "VOUCH_DEMO_SEED",
    ):
        assert f"{name} UNSET" in out, out
    assert "VOUCH_KEY SET" in out and "VOUCH_GRANT SET" in out


def test_the_owner_key_is_let_go_before_the_agent_starts(home, monkeypatch):
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASS)
    _init(monkeypatch)
    _unfenced(monkeypatch, home, "y")
    order = []
    forget, run = _job._forget, _job._run_agent

    def forgetting(signer):
        forget(signer)
        order.append(("forgot", getattr(signer, "_raw_priv", "gone")))

    monkeypatch.setattr(_job, "_forget", forgetting)
    monkeypatch.setattr(_job, "_run_agent", lambda *a: order.append(("ran", None)) or run(*a))
    assert cli.main([*ARGS, "--", sys.executable, "-c", "pass"]) == 0
    assert order == [("forgot", None), ("ran", None)]


def test_approve_takes_its_words_after_an_option_on_every_python(home, monkeypatch):
    """Before Python 3.12, argparse left a word after an option unread."""
    seen = {}
    monkeypatch.setattr(
        _job, "cmd_job_approve", lambda args: seen.update(n=args.n, job=args.job) or 0
    )
    assert cli.main(["job", "approve", "--job", "st_x", "7"]) == 0
    assert seen == {"n": 7, "job": "st_x"}
    started = {}
    monkeypatch.setattr(
        _job, "cmd_job_start", lambda args: started.update(p=args.prompt, c=args.agent_command) or 0
    )
    assert cli.main(["job", "Fix the bug", "--tools", "t.json", "--", "python", "a.py", "--x"]) == 0
    assert started == {"p": "Fix the bug", "c": ["python", "a.py", "--x"]}


@pytest.mark.post_quantum_default
def test_a_card_file_the_agent_swapped_is_not_shown(home, monkeypatch, capfd):
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASS)
    _init(monkeypatch)
    _unfenced(monkeypatch, home, "y")
    assert cli.main([*ARGS, "--", sys.executable, "agent.py"]) == 0
    folder = next((home / ".vouch" / "jobs").iterdir())
    assert "crm_lookup: 2 of 2" in _vouch(home, "job").stdout
    import json as _json

    card = _json.loads((folder / "card.json").read_text("utf-8"))
    card["credentialSubject"]["intent"]["policy"]["job"]["lines"][0]["max"] = 999
    (folder / "card.json").write_text(_json.dumps(card), "utf-8")
    shown = _vouch(home, "job").stdout
    assert "its card cannot be checked" in shown and "of 999" not in shown


def _fence_paths() -> list:
    """What the agent's Python needs inside the fence: the interpreter, its
    libraries and this checkout."""
    paths = {os.path.realpath(p) for p in (sys.prefix, sys.base_prefix, str(REPO))}
    paths.update(os.path.realpath(p) for p in _python_paths())
    paths.add(os.path.dirname(os.path.realpath(sys.executable)))
    out = []
    for p in sorted(paths):
        out += ["--rx", p]
    return out


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or fence.landlock_abi() == 0, reason="needs Landlock"
)
@pytest.mark.post_quantum_default
def test_under_the_fence_the_agent_works_and_cannot_reach_your_key(home, tmp_path):
    sys.path.insert(0, str(DATA))
    try:
        import tool_server
    finally:
        sys.path.remove(str(DATA))
    assert cli.main(["init", "--yes", "--no-passphrase"]) == 0
    owner = KeyManager().list_identities()[0]["did"]
    # The tool server pins the owner with both keys, as `vouch whoami
    # --mldsa-key` prints the ML-DSA one.
    server = tool_server.serve(owner, KeyManager().post_quantum_public_key(owner))
    work = tmp_path / "work"
    work.mkdir()
    (work / "agent.py").write_text((DATA / "fenced_agent.py").read_text("utf-8"), "utf-8")
    try:
        run = _vouch(
            home,
            *ARGS,
            "--workspace",
            str(work),
            *_fence_paths(),
            "--",
            sys.executable,
            "agent.py",
            str(server.server_address[1]),
            str(home),
            stdin="y\n",
        )
    finally:
        server.shutdown()
    out = run.stdout
    assert run.returncode == 0, run.stderr + out
    # A plain key is fine here: the agent cannot reach it.
    assert "Fence: on (Linux)" in out
    assert "Your key is not locked" not in out
    assert "found C1" in out and "found C2" in out
    assert "Stopped: 2 of 2 customers used" in out
    assert "sent to asha@acme.com" in out and "NOT SIGNED" in out
    assert "Waiting: 'deploy' needs the owner's yes first" in out
    assert "KEYS BLOCKED" in out and "JOBS BLOCKED" in out
    assert "SELF-APPROVE EXIT 0" not in out and "SELF-APPROVE EXIT" in out
    shown = _vouch(home, "job")
    assert "deploy: 1 call from 1 agent waits for you" in shown.stdout, shown.stdout
    assert "Say yes to its first with: vouch job approve 2" in shown.stdout, shown.stdout
    approved = _vouch(home, "job", "approve", "2", stdin="y\n")
    assert approved.returncode == 0, approved.stderr
    assert "request 2 (approved): deploy" in _vouch(home, "job").stdout


def test_the_family_view_shows_each_helper_under_the_agent_that_made_it():
    import json

    from vouch.job._report import family_lines
    from vouch.job._rules import rule

    vector = json.loads((REPO / "test-vectors" / "job" / "counter.json").read_text("utf-8"))
    family = rule("job.family", members=vector["end"]["members"])
    lines = family_lines(family)
    assert lines[0] == "family: the agent and 3 helpers, 2 levels deep"
    assert lines[1].startswith("  agent  did:key:")
    # Two helpers of the agent, and one below a helper, in the order of their DIDs.
    depths = [len(line) - len(line.lstrip()) for line in lines[2:5]]
    assert depths in ([4, 6, 4], [4, 4, 6])
    assert all(line.strip().startswith("helper did:key:") for line in lines[2:5])
    many = [{"did": f"did:key:z{i:04d}", "parent": "did:key:zlead"} for i in range(60)]
    shown = family_lines(rule("job.family", members=[{"did": "did:key:zlead"}, *many]))
    assert shown[0] == "family: the agent and 60 helpers, 1 level deep"
    assert shown[-1] == "  ... and 11 more"


def test_revoke_writes_a_signed_stop_file_that_a_device_on_its_own_honours(
    home, monkeypatch, capfd
):
    from vouch import AgentIdentity
    from vouch.job import FileJobStore
    from vouch.job._rules import issue_card, rule

    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASS)
    _init(monkeypatch)
    _unfenced(monkeypatch, home)
    owner, _ = _job._owner(True, False)
    device, spare = rule("job.newIds")["storeId"], rule("job.newIds")["storeId"]
    body = {
        "title": "Look up customers from the robot",
        "endsIn": 3600,
        "lines": [
            {"action": "run_tests"},
            {"action": "crm_lookup", "different": "customer_id", "max": 20, "shares": {device: 7}},
        ],
        "alone": [spare],
    }
    agent = AgentIdentity(persist=False)
    card = issue_card(owner, agent, body, store_id=rule("job.newIds")["storeId"], target="t")
    card_path = home / "robot-card.json"
    card_path.write_text(json.dumps(card), "utf-8")
    for store_id in (device, spare):
        FileJobStore(store_id, create=True)
    capfd.readouterr()
    # On the owner's computer: the card's hub is not here, so only the stop
    # file is written.
    assert cli.main(["revoke", str(card_path)]) == 0
    out = capfd.readouterr().out
    stop_path = home / "robot-card.stop.json"
    assert f"vouch revoke {stop_path}" in out
    held = json.loads(stop_path.read_text("utf-8"))
    assert held["stop"]["credentialSubject"]["decision"] == "stop"
    # A stop file someone else changed stops nothing.
    forged = json.loads(json.dumps(held))
    forged["stop"]["credentialSubject"]["job"] = "uEiAnother"
    forged_path = home / "forged.stop.json"
    forged_path.write_text(json.dumps(forged), "utf-8")
    with pytest.raises(SystemExit, match="does not check out"):
        cli.main(["revoke", str(forged_path)])
    assert FileJobStore(device).read()["stopped"] is False
    # On the device: the owner's file stops every counter of the card there.
    assert cli.main(["revoke", str(stop_path)]) == 0
    assert "Stopped the job" in capfd.readouterr().out
    # It stops that card there, and no other.
    from vouch.delegation.grants import grant_digest

    assert FileJobStore(device).read()["stoppedCards"] == [grant_digest(card)]
    assert FileJobStore(spare).read()["stoppedCards"] == [grant_digest(card)]
    assert FileJobStore(device).read()["stopped"] is False


def test_change_lets_the_owner_give_devices_their_shares_by_name(home, monkeypatch, capfd):
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASS)
    _init(monkeypatch)
    editor = home / "editor.py"
    # Take the # off the ready-made device lines, and split the customers.
    editor.write_text(
        "import sys\n"
        "p = sys.argv[1]\n"
        "t = open(p).read()\n"
        "t = t.replace('# alone:', 'alone:').replace('#   - Drone', '  - Drone')\n"
        "t = t.replace('max: 2 }', 'max: 2, shares: { Drone A: 1, Drone B: 1 } }')\n"
        "open(p, 'w').write(t)\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("EDITOR", f"{sys.executable} {editor}")
    _unfenced(monkeypatch, home, "c", "c", "n")
    capfd.readouterr()
    assert cli.main([*ARGS, "--", sys.executable, "agent.py"]) == 1
    out = capfd.readouterr().out
    assert out.count("JOB CARD") == 3
    assert "    Drone A may use 1 of the 2 customers, Drone B 1\n" in out, out
    assert "On their own: Drone A (st_" in out and "Drone B (st_" in out
    # The second edit starts from the names the owner gave, and adds no hint.
    assert out.count("On their own: Drone A") == 2


def _device_job(home: Path, monkeypatch) -> Dict[str, Any]:
    """A card with one device on its own, kept at that device's counter here,
    and an ask-first call the device's guard refused, so it filed request 1."""
    from vouch import AgentIdentity, Guard
    from vouch.guard import Refused, require
    from vouch.job import FileJobStore
    from vouch.job._rules import call_resource, issue_card, rule
    from vouch.policy import Rules

    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASS)
    _init(monkeypatch)
    _unfenced(monkeypatch, home, "y", "y")
    owner, _ = _job._owner(True, False)
    device = rule("job.newIds")["storeId"]
    body = {
        "title": "Inspect the field and deploy when asked",
        "endsIn": 3600,
        "lines": [{"action": "deploy", "ask": True}],
        "alone": [device],
    }
    agent = AgentIdentity(persist=False)
    hub = rule("job.newIds")["storeId"]
    card = issue_card(owner, agent, body, store_id=hub, target="field")
    store = FileJobStore(device, create=True)
    store.keep_card(card)
    card_id = card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
    guard = Guard(
        Rules(target="field", roots=[owner.did]).allow("deploy", resource="job:*/*"),
        job_store=store,
        audit=False,
    )
    ran: list = []

    @require(guard)
    def deploy(env: str) -> str:
        ran.append(env)
        return env

    def call() -> Any:
        signed = agent.sign(
            action="deploy",
            target="field",
            resource=call_resource(card_id, {"env": "prod"}),
            parent_credential=card,
        )
        return deploy(credential=signed, env="prod")

    with pytest.raises(Refused) as asked:
        call()
    assert asked.value.decision.code == "job_ask"
    return {"device": device, "store": store, "call": call, "ran": ran, "Refused": Refused}


def test_a_device_on_its_own_gets_a_yes_as_a_file_and_spends_it_once(
    home, monkeypatch, capfd, tmp_path
):
    job = _device_job(home, monkeypatch)
    work = tmp_path / "carry"
    work.mkdir()
    monkeypatch.chdir(work)
    capfd.readouterr()
    # On the device: the waiting request goes into a file.
    assert cli.main(["job", "--export", "1"]) == 0
    out = capfd.readouterr().out
    request_file = f"{job['device']}-request-1.json"
    assert f"vouch job approve --file {request_file}" in out
    held = json.loads((work / request_file).read_text("utf-8"))
    assert held["request"]["store"] == job["device"] and "card" in held
    # At the owner's: the exact call is shown, and the yes is a file.
    assert cli.main(["job", "approve", "--file", request_file]) == 0
    out = capfd.readouterr().out
    assert '"env": "prod"' in out and "deploy at field" in out
    yes_file = f"{job['device']}-request-1.yes.json"
    assert f"vouch job --import {yes_file}" in out
    assert "5 minutes" not in out
    # A yes someone changed does not check out, and nothing is kept.
    forged = json.loads((work / yes_file).read_text("utf-8"))
    forged["approval"]["credentialSubject"]["request"] = "1" * 22
    (work / "forged.json").write_text(json.dumps(forged), "utf-8")
    with pytest.raises(SystemExit, match="does not check out"):
        cli.main(["job", "--import", "forged.json"])
    assert not job["store"].read()["requests"][0].get("approved")
    # On the device: the yes is kept, and the call goes through once.
    assert cli.main(["job", "--import", yes_file]) == 0
    out = capfd.readouterr().out
    assert "goes through, once" in out and f"vouch job --job {job['device']}" in out
    assert job["call"]() == "prod"
    with pytest.raises(job["Refused"]) as again:
        job["call"]()
    assert again.value.decision.code == "job_ask"
    assert job["ran"] == ["prod"]


def test_a_request_file_for_a_card_you_did_not_sign_is_refused(home, monkeypatch, tmp_path):
    job = _device_job(home, monkeypatch)
    monkeypatch.chdir(tmp_path)
    assert cli.main(["job", "--export", "1", "--job", job["device"]]) == 0
    path = tmp_path / f"{job['device']}-request-1.json"
    held = json.loads(path.read_text("utf-8"))
    held["card"]["issuer"] = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
    path.write_text(json.dumps(held), "utf-8")
    with pytest.raises(SystemExit, match="not on this computer, or not one you signed"):
        cli.main(["job", "approve", "--file", str(path)])
    (tmp_path / "other.json").write_text(json.dumps({"stop": {}, "card": {}}), "utf-8")
    with pytest.raises(SystemExit, match="is not a request file"):
        cli.main(["job", "approve", "--file", str(tmp_path / "other.json")])


def test_the_file_flags_say_how_they_are_used(home, monkeypatch):
    _unfenced(monkeypatch, home)
    with pytest.raises(SystemExit, match="--file goes with approve"):
        cli.main(["job", "--file", "x.json"])
    with pytest.raises(SystemExit, match="on its own"):
        cli.main(["job", "do it", "--export", "1"])
    with pytest.raises(SystemExit, match="no open request 4"):
        cli.main(["job", "--export", "4"])


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or fence.landlock_abi() == 0, reason="needs Landlock"
)
@pytest.mark.post_quantum_default
def test_under_the_fence_a_venv_python_starts_with_no_rx_flag(home, tmp_path):
    """A virtual environment outside the workspace starts with no --rx: its
    folder and its Python's are opened for reading and running, and not for
    writing."""
    import venv

    assert cli.main(["init", "--yes", "--no-passphrase"]) == 0
    env_dir = tmp_path / "agent-venv"
    venv.EnvBuilder(with_pip=False, symlinks=True).create(str(env_dir))
    work = tmp_path / "work"
    work.mkdir()
    (work / "card.yaml").write_text("job: Say hello\nfree:\n  - hello\n", "utf-8")
    probe = (
        "import sys, os\n"
        "print('STARTED', sys.prefix)\n"
        "try:\n"
        "    open(os.path.join(sys.prefix, 'planted.txt'), 'w').write('x')\n"
        "    print('WROTE')\n"
        "except OSError:\n"
        "    print('NO WRITE')\n"
    )
    run = _vouch(
        home,
        "job",
        "--limits",
        str(work / "card.yaml"),
        "--workspace",
        str(work),
        "--",
        str(env_dir / "bin" / "python"),
        "-I",
        "-c",
        probe,
        stdin="y\n",
    )
    assert run.returncode == 0, run.stderr + run.stdout
    assert f"STARTED {env_dir}" in run.stdout, run.stderr + run.stdout
    assert "the agent may read and run its Python at:" in run.stderr
    assert str(env_dir) in run.stderr
    # Opened for reading and running only.
    assert "NO WRITE" in run.stdout and "WROTE" not in run.stdout
    assert not (env_dir / "planted.txt").exists()


@pytest.mark.post_quantum_default
def test_a_job_whose_tools_skip_the_guard_is_told_nothing_was_checked(
    home, monkeypatch, capfd, tmp_path
):
    """An agent that calls its tools as plain functions gets past every limit,
    since no guard sees the calls. vouch job says so when the agent stops,
    instead of leaving the owner to think the card held."""
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASS)
    _init(monkeypatch)
    _unfenced(monkeypatch, home, "y")
    work = tmp_path / "plain"
    work.mkdir()
    (work / "card.yaml").write_text(
        "job: Look up customers\nlimited:\n  - crm_lookup: { different: customer_id, max: 2 }\n"
        "ask_first:\n  - deploy\n",
        "utf-8",
    )
    (work / "agent.py").write_text(
        "def crm_lookup(customer_id):\n    return 'found ' + customer_id\n"
        "def deploy(env):\n    return 'deployed ' + env\n"
        "for c in ('C1', 'C2', 'C3'):\n    print(crm_lookup(c))\n"
        "print(deploy('prod'))\n",
        "utf-8",
    )
    monkeypatch.chdir(work)
    capfd.readouterr()
    assert cli.main(["job", "--limits", "card.yaml", "--", sys.executable, "agent.py"]) == 0
    seen = capfd.readouterr()
    assert "Checked: each call that goes through a guard" in seen.out
    assert "found C3" in seen.out and "deployed prod" in seen.out
    assert "so far no call went through a guard, so the card checked nothing" in seen.err
    assert "sign_tools(tools, guard=guard)" in seen.err
    assert "what the guards checked" not in seen.err


@pytest.mark.post_quantum_default
def test_a_guarded_job_ends_with_what_the_guards_counted(home, monkeypatch, capfd):
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASS)
    _init(monkeypatch)
    _unfenced(monkeypatch, home, "y")
    capfd.readouterr()
    assert cli.main([*ARGS, "--", sys.executable, "agent.py"]) == 0
    err = capfd.readouterr().err
    assert "vouch job: what the guards checked under this card so far:" in err, err
    # With no fence, the counts are said to be a file the agent could change.
    assert "the agent ran with no fence, so these counts come from a file" in err, err
    assert "crm_lookup: 2 of 2 customers used" in err, err
    assert "deploy: 1 call from 1 agent waits for you" in err, err
    assert "the card checked nothing" not in err


@pytest.mark.post_quantum_default
def test_revoking_a_job_by_its_id_stops_it_like_its_card_file(home, monkeypatch, capfd):
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASS)
    _init(monkeypatch)
    _unfenced(monkeypatch, home, "y")
    assert cli.main([*ARGS, "--", sys.executable, "agent.py"]) == 0
    folder = next((home / ".vouch" / "jobs").iterdir())
    # vouch job prints the short command, with the job's id.
    assert f"vouch job: to stop it: vouch revoke {folder.name}" in capfd.readouterr().err
    stopped = _vouch(home, "revoke", folder.name)
    assert stopped.returncode == 0, stopped.stderr
    assert stopped.stdout.count(f"Stopped the job {folder.name}") == 1
    assert "not a DID" not in stopped.stderr
    assert "(stopped)" in _vouch(home, "job").stdout


@pytest.mark.post_quantum_default
def test_a_job_id_stops_that_job_even_beside_a_file_of_that_name(
    home, monkeypatch, capfd, tmp_path
):
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASS)
    _init(monkeypatch)
    _unfenced(monkeypatch, home, "y")
    assert cli.main([*ARGS, "--", sys.executable, "agent.py"]) == 0
    folder = next((home / ".vouch" / "jobs").iterdir())
    # A file in the folder where the command is typed, named as the job's id,
    # holding a changed copy of the card.
    here = tmp_path / "here"
    here.mkdir()
    card = json.loads((folder / "card.json").read_text("utf-8"))
    card["credentialSubject"]["intent"]["policy"]["job"]["countedAt"]["store"] = (
        "st_1111111111111111111111"
    )
    (here / folder.name).write_text(json.dumps(card), "utf-8")
    stopped = _vouch(home, "revoke", folder.name, cwd=here)
    assert stopped.returncode == 0, stopped.stderr
    assert f"Stopped the job {folder.name}" in stopped.stdout
    from vouch.job import FileJobStore

    assert FileJobStore(folder.name).read()["stopped"] is True


@pytest.mark.post_quantum_default
def test_a_card_file_stops_a_job_here_only_when_it_is_that_jobs_card(
    home, monkeypatch, capfd, tmp_path
):
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASS)
    _init(monkeypatch)
    _unfenced(monkeypatch, home, "y")
    assert cli.main([*ARGS, "--", sys.executable, "agent.py"]) == 0
    folder = next((home / ".vouch" / "jobs").iterdir())
    from vouch.job import FileJobStore

    # A card whose words were changed after signing names this job.
    card = json.loads((folder / "card.json").read_text("utf-8"))
    card["credentialSubject"]["intent"]["policy"]["job"]["title"] = "Something else"
    changed = tmp_path / "changed-card.json"
    changed.write_text(json.dumps(card), "utf-8")
    refused = _vouch(home, "revoke", str(changed))
    assert refused.returncode != 0
    assert f"To stop the job it names: vouch revoke {folder.name}" in refused.stderr
    assert FileJobStore(folder.name).read()["stopped"] is False
    # The job's own card file still stops it.
    stopped = _vouch(home, "revoke", str(folder / "card.json"))
    assert stopped.returncode == 0, stopped.stderr
    assert FileJobStore(folder.name).read()["stopped"] is True


@pytest.mark.post_quantum_default
def test_your_own_card_stops_its_job_even_when_the_kept_copy_was_changed(
    home, monkeypatch, capfd, tmp_path
):
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASS)
    _init(monkeypatch)
    _unfenced(monkeypatch, home, "y")
    assert cli.main([*ARGS, "--", sys.executable, "agent.py"]) == 0
    folder = next((home / ".vouch" / "jobs").iterdir())
    mine = tmp_path / "my-card.json"
    mine.write_text((folder / "card.json").read_text("utf-8"), "utf-8")
    kept = json.loads(mine.read_text("utf-8"))
    kept["credentialSubject"]["intent"]["policy"]["job"]["title"] = "Something else"
    (folder / "card.json").chmod(0o600)
    (folder / "card.json").write_text(json.dumps(kept), "utf-8")
    stopped = _vouch(home, "revoke", str(mine))
    assert stopped.returncode == 0, stopped.stderr
    assert stopped.stdout.count(f"Stopped the job {folder.name}") == 1
    assert "was changed" in stopped.stderr
    from vouch.job import FileJobStore

    assert FileJobStore(folder.name).read()["stopped"] is True


def test_a_changed_card_gets_no_signed_stop_file(home, monkeypatch, capfd):
    from vouch import AgentIdentity
    from vouch.job._rules import issue_card, rule

    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASS)
    _init(monkeypatch)
    _unfenced(monkeypatch, home)
    owner, _ = _job._owner(True, False)
    body = {
        "title": "Look up customers from the robot",
        "endsIn": 3600,
        "lines": [{"action": "run_tests"}],
        "alone": [rule("job.newIds")["storeId"]],
    }
    card = issue_card(
        owner,
        AgentIdentity(persist=False),
        body,
        store_id=rule("job.newIds")["storeId"],
        target="t",
    )
    card["credentialSubject"]["intent"]["policy"]["job"]["title"] = "Something else"
    card_path = home / "robot-card.json"
    card_path.write_text(json.dumps(card), "utf-8")
    capfd.readouterr()
    cli.main(["revoke", str(card_path)])
    assert "stops no job here" in capfd.readouterr().err
    assert not (home / "robot-card.stop.json").exists()


def test_revoking_a_job_id_that_is_not_here_says_so(home):
    gone = _vouch(home, "revoke", "st_5DU2L2vQsyTXuu9NEUKT3f")
    assert gone.returncode != 0
    assert "there is no job st_5DU2L2vQsyTXuu9NEUKT3f on this computer" in gone.stderr
    # Something shaped like a path is never read as a job id.
    odd = _vouch(home, "revoke", "st_../../keys")
    assert "there is no job" not in odd.stderr


@pytest.mark.post_quantum_default
def test_a_job_whose_card_was_swapped_is_still_stopped_by_its_id(home, monkeypatch, capfd):
    """The card beside a job's counts could be changed by an agent running as
    you. By its id the job's own counter is stopped all the same, and the
    changed card is put on no server's list."""
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASS)
    _init(monkeypatch)
    _unfenced(monkeypatch, home, "y")
    assert cli.main([*ARGS, "--", sys.executable, "agent.py"]) == 0
    folder = next((home / ".vouch" / "jobs").iterdir())
    card_file = folder / "card.json"
    card = json.loads(card_file.read_text("utf-8"))
    card["credentialSubject"]["intent"]["policy"]["job"]["countedAt"]["store"] = (
        "st_5DU2L2vQsyTXuu9NEUKT3f"
    )
    card_file.chmod(0o600)
    card_file.write_text(json.dumps(card), "utf-8")
    stopped = _vouch(home, "revoke", folder.name)
    assert stopped.returncode == 0, stopped.stderr
    assert f"Stopped the job {folder.name}" in stopped.stdout
    assert "no server's revoked list was changed" in stopped.stdout
    from vouch.job import FileJobStore

    assert FileJobStore(folder.name).read()["stopped"] is True
    undo = _vouch(home, "revoke", "--undo", folder.name)
    assert undo.returncode != 0
