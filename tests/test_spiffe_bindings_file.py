"""Workspace bindings in a file: ``SpiffeBindings("bindings.json")``, the
``vouch bind`` command that writes it, and a guard that was given no bindings.
"""

import json
from datetime import datetime, timedelta, timezone

import pytest
from _spiffe_kit import Authority

from vouch.guard import Call, Guard
from vouch.identity import spiffe


@pytest.fixture
def bindings_file(tmp_path):
    from vouch import Agent

    agents = [Agent(persist=False) for _ in range(2)]
    made = [
        spiffe.issue_binding(agent.signer, f"spiffe://example.org/{name}")
        for agent, name in zip(agents, ("alice", "bob"))
    ]
    path = tmp_path / "bindings.json"
    path.write_text(json.dumps(made[:1]))
    return path, agents, made


def test_a_file_of_bindings_is_read_again_at_every_check(bindings_file, caplog):
    path, (alice, bob), made = bindings_file
    held = spiffe.SpiffeBindings(path)
    names = [f"spiffe://example.org/{name}" for name in ("alice", "bob")]
    assert held.refusal(alice.did, names[0]) is None
    assert held.refusal(bob.did, names[1]) == spiffe.DETAIL_NO_BINDING
    path.write_text(json.dumps(made))
    assert held.refusal(bob.did, names[1]) is None
    path.write_text(json.dumps(made[1:]))
    assert held.refusal(alice.did, names[0]) == spiffe.DETAIL_NO_BINDING
    # One binding alone is a file of bindings too.
    path.write_text(json.dumps(made[0]))
    assert held.refusal(alice.did, names[0]) is None

    forged = json.loads(json.dumps(made))
    forged[1]["credentialSubject"]["spiffeId"] = names[0]
    for text in ("{", "[]x", '"text"', "3", "[" * 100_000, "\xff"):
        path.write_text(json.dumps(made[:1]))
        assert held.refusal(alice.did, names[0]) is None
        path.write_text(text, encoding="latin-1")
        caplog.clear()
        with caplog.at_level("WARNING", logger="vouch.identity.spiffe"):
            for _ in range(3):
                assert held.refusal(alice.did, names[0]) == spiffe.DETAIL_NO_BINDING
        assert len([r for r in caplog.records if "none in it counts" in r.getMessage()]) == 1, text
    path.unlink()
    assert held.refusal(alice.did, names[0]) == spiffe.DETAIL_NO_BINDING
    path.write_text(json.dumps(made[:1]))
    assert held.refusal(alice.did, names[0]) is None


def test_one_binding_that_does_not_verify_stops_only_itself(bindings_file, caplog):
    path, (alice, bob), made = bindings_file
    held = spiffe.SpiffeBindings(path)
    forged = json.loads(json.dumps(made[1]))
    forged["credentialSubject"]["spiffeId"] = "spiffe://example.org/alice"
    path.write_text(json.dumps([forged, "junk", {"issuer": "did:x:\nDENY"}, *made]))
    with caplog.at_level("WARNING", logger="vouch.identity.spiffe"):
        for _ in range(3):
            assert held.refusal(alice.did, "spiffe://example.org/alice") is None
            assert held.refusal(bob.did, "spiffe://example.org/bob") is None
            assert held.refusal(bob.did, "spiffe://example.org/alice") == spiffe.DETAIL_MISMATCH
    said = [r.getMessage() for r in caplog.records]
    assert len(said) == 3
    assert f"binding_signature_invalid (number 1 in {path}, by {bob.did})" in said[0]
    assert "number 2" in said[1] and "number 3" in said[2] and "DENY" not in said[2]
    # At start it is an error, which names the one to look at.
    with pytest.raises(spiffe.SpiffeError, match=r"number 1 in .*bindings\.json, by did:key:"):
        spiffe.SpiffeBindings(path)


def test_a_pipe_or_a_device_in_place_of_the_file_never_waits(bindings_file):
    import os

    path, (alice, _bob), made = bindings_file
    held = spiffe.SpiffeBindings(path)
    alice_at = (alice.did, "spiffe://example.org/alice")
    for swap in (os.mkfifo, lambda p: os.symlink("/dev/zero", p), os.mkdir):
        path.unlink()
        swap(path)
        assert held.refusal(*alice_at) == spiffe.DETAIL_NO_BINDING
        with pytest.raises((OSError, ValueError)):
            spiffe.SpiffeBindings(path)
        os.rmdir(path) if path.is_dir() else path.unlink()
        path.write_text(json.dumps(made[:1]))
        assert held.refusal(*alice_at) is None
    path.write_bytes(b"\xef\xbb\xbf" + path.read_bytes())
    assert held.refusal(*alice_at) is None


class _Site:
    """An agent at a domain (did:web), whose key a guard looks up in its DID
    document, which may change."""

    did = "did:web:agent.example"

    def __init__(self, folder):
        self.path = folder / "bindings.json"
        self.new_key()

    def new_key(self):
        from vouch.keys import generate_identity
        from vouch.signer import Signer

        self.key = generate_identity()
        self.signer = Signer(private_key=self.key.private_key_jwk, did=self.did)

    def document(self, did):
        assert did == self.did
        method = {
            "id": f"{did}#key-1",
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": self.signer.get_public_key_multikey(),
        }
        return {"id": did, "verificationMethod": [method], "assertionMethod": [method["id"]]}

    def guard(self, **options):
        from vouch.policy import resolve_policy

        policy = {
            "version": 1,
            "target": "files",
            "trust": {"issuers": [self.did]},
            "checks": {"revocation": False},
            "rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}],
        }
        bindings = spiffe.SpiffeBindings(self.path, **options)
        return Guard(resolve_policy(policy), spiffe=bindings, did_fetch=self.document)

    def call(self, guard, peer="spiffe://example.org/billing", **more):
        signed = self.signer.sign({"action": "read", "target": "files", "resource": "reports/q3"})
        return guard.check(signed, Call("read", "reports/q3", peer_spiffe_id=peer, **more))


def test_an_agent_at_a_domain_is_bound_with_the_key_its_calls_are_checked_with(tmp_path, caplog):
    site = _Site(tmp_path)
    binding = spiffe.issue_binding(site.signer, "spiffe://example.org/billing")
    site.path.write_text(json.dumps([binding]))
    guard = site.guard()
    assert site.call(guard).allowed
    other = site.call(guard, "spiffe://example.org/other")
    assert (other.allowed, other.detail) == (False, spiffe.DETAIL_MISMATCH)

    # Somebody else's signature under its name gives nobody a way in.
    thief = _Site(tmp_path)
    forged = spiffe.issue_binding(thief.signer, "spiffe://example.org/other")
    site.path.write_text(json.dumps([forged, binding]))
    assert site.call(guard).allowed
    assert site.call(guard, "spiffe://example.org/other").detail == spiffe.DETAIL_MISMATCH
    site.path.write_text(json.dumps([forged]))
    said = site.call(guard, "spiffe://example.org/other")
    assert (said.allowed, said.detail) == (False, spiffe.DETAIL_BINDING_INVALID)

    # Added while the server runs, next to a did:key agent's own.
    site.path.write_text(json.dumps([binding]))
    assert site.call(guard).allowed
    # With a new key it is bound again.
    site.new_key()
    guard = site.guard()
    assert site.call(guard).detail == spiffe.DETAIL_BINDING_INVALID
    renewed = spiffe.issue_binding(site.signer, "spiffe://example.org/billing")
    site.path.write_text(json.dumps([binding, renewed]))
    assert site.call(guard).allowed


def test_an_agent_at_a_domain_can_send_its_binding_with_the_call(tmp_path):
    site, thief = _Site(tmp_path), _Site(tmp_path)
    site.path.write_text("[]")
    guard = site.guard(accept_presented=True)
    for signer, allowed in ((site.signer, True), (thief.signer, False)):
        binding = spiffe.issue_binding(signer, "spiffe://example.org/billing")
        assert site.call(guard, spiffe_binding=binding).allowed is allowed


def test_bindings_added_in_code_stay_when_the_file_goes(bindings_file):
    path, (alice, bob), made = bindings_file
    held = spiffe.SpiffeBindings(str(path))
    held.add(made[1])
    path.unlink()
    assert held.refusal(alice.did, "spiffe://example.org/alice") == spiffe.DETAIL_NO_BINDING
    assert held.refusal(bob.did, "spiffe://example.org/bob") is None


def test_a_file_that_cannot_be_used_stops_the_start(bindings_file):
    path, _agents, made = bindings_file
    with pytest.raises(OSError):
        spiffe.SpiffeBindings(str(path) + ".not-there")
    path.write_text("{")
    with pytest.raises(ValueError, match="not JSON"):
        spiffe.SpiffeBindings(path)
    made[0]["credentialSubject"]["spiffeId"] = "spiffe://example.org/other"
    path.write_text(json.dumps(made))
    with pytest.raises(spiffe.SpiffeError):
        spiffe.SpiffeBindings(path)


@pytest.fixture
def at_home(tmp_path, monkeypatch, capsys):
    from vouch.cli import main
    from vouch.keys import KeyManager

    # The folder is read when vouch.keys is imported, so it is set here too.
    keys, real = str(tmp_path / "home" / "keys"), KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=None: real(self, key_dir or keys)
    )
    for name in ("VOUCH_DID", "VOUCH_KEY", "VOUCH_GRANT", "VOUCH_POLICY", "VOUCH_KEY_PASSPHRASE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)

    def run(*words):
        monkeypatch.setattr("sys.argv", ["vouch", *words])
        try:
            code = main()
        except SystemExit as exc:
            code = exc.code
        said = capsys.readouterr()
        return code or 0, said.out, said.err

    assert run("init", "-y")[0] == 0
    return tmp_path, run, run("whoami")[1].strip()


def _workspace_file(folder, path="/alice", **window):
    from cryptography.hazmat.primitives import serialization

    now = datetime.now(timezone.utc)
    window = {
        "not_before": now - timedelta(minutes=5),
        "not_after": now + timedelta(hours=1),
        **window,
    }
    cert, _key = Authority("example.org", now=now).svid(path, **window)
    file = folder / "workspace.pem"
    file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return file


def test_vouch_bind_writes_what_a_server_reads(at_home):
    folder, run, did = at_home
    _workspace_file(folder)
    code, said, _ = run("bind", "workspace.pem")
    assert code == 0 and "Wrote bindings.json" in said and did in said
    assert "runs in spiffe://example.org/alice" in said
    held = spiffe.SpiffeBindings("bindings.json")
    assert held.refusal(did, "spiffe://example.org/alice") is None
    # Again renews it, and another workspace is added: the server needs no restart.
    code, said, _ = run("bind", "workspace.pem", "--valid-for", "30d")
    assert code == 0 and "Renewed in bindings.json" in said
    code, said, _ = run("bind", "spiffe://example.org/bob")
    assert code == 0 and "Added to bindings.json" in said
    assert held.spiffe_ids(did) == ["spiffe://example.org/alice", "spiffe://example.org/bob"]


def test_vouch_bind_refuses_what_a_server_would_not_take(at_home):
    folder, run, _did = at_home
    now = datetime.now(timezone.utc)
    hours = timedelta(hours=1)
    _workspace_file(folder, not_before=now - 2 * hours, not_after=now - hours)
    code, _, said = run("bind", "workspace.pem")
    assert code == 1 and "it has expired" in said
    (folder / "junk.pem").write_text("junk")
    (folder / "mine.json").write_text("{")
    (folder / "policy.json").write_text('{"version": 1}')
    _workspace_file(folder)
    for words, why in (
        (["junk.pem"], "not the certificate"),
        (["nothing.pem"], "cannot read nothing.pem"),
        (["spiffe://Example.org/alice"], "small letters"),
        (["spiffe://example.org"], "small letters"),
        (["workspace.pem", "--valid-for", "31d"], "30 days"),
        (["workspace.pem", "--valid-for", "0s"], "30 days"),
        (["workspace.pem", "--out", "mine.json"], "is not JSON"),
        (["workspace.pem", "--out", "policy.json"], "holds something other than bindings"),
        (["workspace.pem", "--out", "no/such/folder.json"], "there is no such folder"),
    ):
        code, _, said = run("bind", *words)
        assert code == 1 and why in said, (words, said)
    assert not (folder / "bindings.json").exists()
    assert (folder / "mine.json").read_text() == "{"
    assert (folder / "policy.json").read_text() == '{"version": 1}'


def test_vouch_bind_writes_to_a_pipe(at_home):
    """``--out /dev/stdout | next command`` and ``--out >(command)``."""
    import os
    import subprocess
    import sys

    folder, _run, did = at_home
    _workspace_file(folder)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    done = subprocess.run(
        [sys.executable, "-m", "vouch.cli", "bind", "workspace.pem", "--out", "/dev/stdout"],
        cwd=folder,
        env={**os.environ, "PYTHONPATH": root},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)[0]["issuer"] == did
    assert "Wrote /dev/stdout" in done.stderr and "SpiffeBindings" not in done.stderr


def test_a_guard_that_checks_no_workspace_refuses_a_call_that_names_one():
    from vouch import Agent
    from vouch.guard._engine import DETAIL_NO_WORKSPACE_CHECK
    from vouch.policy import resolve_policy

    agent = Agent(persist=False)
    policy = {
        "version": 1,
        "target": "files",
        "trust": {"issuers": [agent.did]},
        "checks": {"revocation": False},
        "rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}],
    }
    guard = Guard(resolve_policy(policy))
    signed = agent.sign(action="read", target="files", resource="reports/q3")
    for peer in ("spiffe://example.org/alice", ""):
        said = guard.check(signed, Call("read", "reports/q3", peer_spiffe_id=peer))
        assert (said.allowed, said.detail) == (False, DETAIL_NO_WORKSPACE_CHECK)
    assert guard.check(signed, Call("read", "reports/q3")).allowed
