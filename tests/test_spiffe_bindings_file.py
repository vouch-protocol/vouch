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
    from vouch import AgentIdentity

    agents = [AgentIdentity(persist=False) for _ in range(2)]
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
    post_quantum = False

    def __init__(self, folder):
        self.path = folder / "bindings.json"
        self.new_key()

    def new_key(self):
        from vouch.keys import generate_identity
        from vouch.signer import Signer

        self.key = generate_identity(post_quantum=True)
        self.signer = Signer(
            private_key=self.key.private_key_jwk,
            did=self.did,
            mldsa_keypair=self.key.mldsa_keypair(),
        )

    def document(self, did):
        assert did == self.did
        keys = [self.signer.get_public_key_multikey()]
        if self.post_quantum:
            keys.append(self.signer.public_key_mldsa_multikey())
        methods = [
            {
                "id": f"{did}#key-{number}",
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": key,
            }
            for number, key in enumerate(keys, 1)
        ]
        return {
            "id": did,
            "verificationMethod": methods,
            "assertionMethod": [method["id"] for method in methods],
        }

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
        sign = self.signer.sign_post_quantum if self.post_quantum else self.signer.sign
        signed = sign({"action": "read", "target": "files", "resource": "reports/q3"})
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


def test_a_binding_of_an_agent_that_signs_post_quantum_needs_both_proofs(tmp_path):
    """Nothing is pinned here and the policy asks for nothing: the ML-DSA key
    is in the agent's DID document, and its call carries that proof. Then its
    binding counts with both proofs, sent with the call or kept here."""
    site = _Site(tmp_path)
    site.post_quantum = True
    billing = "spiffe://example.org/billing"
    alone = spiffe.issue_binding(site.signer, billing, post_quantum=False)
    both = spiffe.issue_binding(site.signer, billing, post_quantum=True)
    cut = {**both, "proof": [p for p in both["proof"] if p["cryptosuite"] == "eddsa-jcs-2022"]}
    site.path.write_text("[]")
    guard = site.guard(accept_presented=True)
    for binding in (alone, cut):
        sent = site.call(guard, spiffe_binding=binding)
        assert (sent.allowed, sent.detail) == (False, spiffe.DETAIL_BINDING_INVALID)
    assert site.call(guard, spiffe_binding=both).allowed
    # A set with one proof is no proof set: it is not even kept.
    for binding, detail in (
        (alone, spiffe.DETAIL_BINDING_INVALID),
        (cut, spiffe.DETAIL_NO_BINDING),
    ):
        site.path.write_text(json.dumps([binding]))
        kept = site.call(guard)
        assert (kept.allowed, kept.detail) == (False, detail)
    site.path.write_text(json.dumps([both]))
    assert site.call(guard).allowed
    # An agent that signs its calls with Ed25519 alone, on a guard that opted
    # out, has either one counted.
    site.post_quantum = False
    for binding in (alone, both):
        site.path.write_text(json.dumps([binding]))
        assert site.call(guard).allowed


def _said(caplog, words):
    return [r.getMessage() for r in caplog.records if words in r.getMessage()]


def test_a_key_that_could_not_be_looked_up_is_asked_for_again(tmp_path, caplog):
    site = _Site(tmp_path)
    binding = spiffe.issue_binding(site.signer, "spiffe://example.org/billing")
    asked, down = [], [True]

    def look_up(did):
        asked.append(did)
        if down[0]:
            raise TimeoutError
        return site.signer.get_public_key_multikey()

    billing = (site.did, "spiffe://example.org/billing")
    site.path.write_text("[]")
    held = spiffe.SpiffeBindings(site.path, key_resolver=look_up)
    site.path.write_text(json.dumps([binding]))
    for _ in range(3):
        assert held.refusal(*billing) == spiffe.DETAIL_BINDING_INVALID
    assert len(_said(caplog, "does not count: binding_key_unresolved")) == 1
    down[0] = False
    assert held.refusal(*billing) is None
    # What it answered is kept for five minutes.
    before = len(asked)
    down[0] = True
    assert held.refusal(*billing) is None and len(asked) == before
    now = datetime.now(timezone.utc)
    soon, later = now + timedelta(minutes=4), now + timedelta(minutes=6)
    assert held.refusal(*billing, now=soon) is None and len(asked) == before
    assert held.refusal(*billing, now=later) == spiffe.DETAIL_BINDING_INVALID
    assert held.refusal(*billing, now=soon) == spiffe.DETAIL_BINDING_INVALID
    assert len(_said(caplog, "does not count: binding_key_unresolved")) == 2
    # The same when it is down as the server starts, and for a did:key.
    held = spiffe.SpiffeBindings(site.path, key_resolver=look_up)
    assert held.refusal(*billing) == spiffe.DETAIL_BINDING_INVALID
    down[0] = False
    assert held.refusal(*billing) is None


def test_a_key_is_looked_up_once_for_a_call(tmp_path):
    """However many bindings the agent has; the one that names the caller's
    workspace is looked at first, and it is enough."""
    site = _Site(tmp_path)
    names = [f"spiffe://example.org/{n}" for n in range(9)]
    asked, answer = [], [None]

    def look_up(did):
        asked.append(did)
        return answer[0]

    made = [spiffe.issue_binding(site.signer, name) for name in names]
    held = spiffe.SpiffeBindings(key_resolver=look_up, accept_presented=True)
    for binding in made:
        held.add(binding)
    for sent in (None, made[0]):
        asked.clear()
        assert held.refusal(site.did, names[4], presented=sent) == spiffe.DETAIL_BINDING_INVALID
        assert asked == [site.did]
    answer[0] = site.signer.get_public_key_multikey()
    asked.clear()
    assert held.refusal(site.did, names[4]) is None
    assert asked == [site.did]
    assert held.refusal(site.did, "spiffe://example.org/none") == spiffe.DETAIL_MISMATCH


def test_a_changed_file_asks_for_no_key_until_the_agent_calls(tmp_path, caplog):
    """An agent gets a new key and binds itself again, and the owner's look-up
    learns the key a little later: the binding counts from then on. A change
    of the file looks up no other agent, and this one once."""
    site = _Site(tmp_path)
    billing = (site.did, "spiffe://example.org/billing")
    old = site.signer.get_public_key_multikey()
    asked, answer = [], [old]

    def look_up(did):
        asked.append(did)
        return answer[0]

    site.path.write_text(json.dumps([spiffe.issue_binding(site.signer, billing[1])]))
    held = spiffe.SpiffeBindings(site.path, key_resolver=look_up)
    assert held.refusal(*billing) is None
    site.new_key()
    other = _Site(tmp_path)
    other.did = "did:web:other.example.org"
    other.new_key()
    names = [billing[1], *(f"spiffe://example.org/{n}" for n in range(5))]
    made = [spiffe.issue_binding(site.signer, name) for name in names]
    made.append(spiffe.issue_binding(other.signer, "spiffe://example.org/other"))
    asked.clear()
    site.path.write_text(json.dumps(made))
    assert held.refusal(*billing) == spiffe.DETAIL_BINDING_INVALID
    assert asked == [site.did]
    assert _said(caplog, "binding_signature_invalid")
    answer[0] = site.signer.get_public_key_multikey()
    assert held.refusal(*billing) is None


def test_a_sent_binding_looks_up_nobody_but_the_caller(tmp_path):
    site, other = _Site(tmp_path), _Site(tmp_path)
    other.did = "did:web:other.example.org"
    other.new_key()
    asked = []
    held = spiffe.SpiffeBindings(key_resolver=asked.append, accept_presented=True)
    sent = spiffe.issue_binding(other.signer, "spiffe://example.org/billing")
    said = held.refusal(site.did, "spiffe://example.org/billing", presented=sent)
    assert (said, asked) == (spiffe.DETAIL_BINDING_INVALID, [])


def test_a_did_key_agent_and_a_look_up_that_fails(tmp_path):
    """The same answer whenever the look-up failed: at the start, or later."""
    from vouch import AgentIdentity

    agent, name = AgentIdentity(persist=False), "spiffe://example.org/alice"
    down = [False]

    def look_up(did):
        if down[0]:
            raise TimeoutError
        return None

    binding = spiffe.issue_binding(agent, name)
    later = datetime.now(timezone.utc) + timedelta(minutes=6)
    for down[0] in (False, True):
        held = spiffe.SpiffeBindings(key_resolver=look_up)
        held.add(binding)
        down[0] = False
        assert held.refusal(agent.did, name) is None
        down[0] = True
        assert held.refusal(agent.did, name) is None
        assert held.refusal(agent.did, name, now=later) == spiffe.DETAIL_BINDING_INVALID


def test_a_binding_in_the_file_must_be_utf_8(tmp_path):
    """As for the TypeScript and Go guards: one binding with a damaged letter
    is left out alone, and a file in another encoding is no list."""
    site = _Site(tmp_path)
    binding = spiffe.issue_binding(site.signer, "spiffe://example.org/billing")
    site.path.write_text(json.dumps([binding]), encoding="utf-8-sig")
    assert spiffe.SpiffeBindings(site.path).spiffe_ids(site.did)
    site.path.write_text(json.dumps([binding]), encoding="utf-16")
    with pytest.raises(ValueError, match="it is not JSON"):
        spiffe.SpiffeBindings(site.path)
    site.path.write_text("[]")
    held = spiffe.SpiffeBindings(site.path)
    damaged = {**binding, "note": "é"}
    text = json.dumps([damaged, binding], ensure_ascii=False)
    site.path.write_text(text, encoding="latin-1")
    key = site.signer.get_public_key_multikey()
    assert held.refusal(site.did, "spiffe://example.org/billing", issuer_key=key) is None


def test_the_log_gives_each_reason_once(tmp_path, caplog):
    site, thief = _Site(tmp_path), _Site(tmp_path)
    forged = spiffe.issue_binding(thief.signer, "spiffe://example.org/billing")
    key = [None]
    held = spiffe.SpiffeBindings(key_resolver=lambda did: key[0])
    held.add(forged)
    for key[0] in (None, site.signer.get_public_key_multikey()):
        for _ in range(3):
            assert held.refusal(site.did, "spiffe://example.org/billing") is not None
    for why in ("binding_key_unresolved", "binding_signature_invalid"):
        assert len(_said(caplog, f"does not count: {why}")) == 1


def test_your_own_key_resolver_decides_whose_binding_counts(tmp_path):
    """It is asked in place of the key the call was checked with."""
    site, thief = _Site(tmp_path), _Site(tmp_path)
    own = spiffe.issue_binding(site.signer, "spiffe://example.org/billing")
    other = spiffe.issue_binding(thief.signer, "spiffe://example.org/billing")
    site.path.write_text("[]")
    guard = site.guard(
        accept_presented=True, key_resolver=lambda did: thief.signer.get_public_key_multikey()
    )
    for binding, allowed in ((own, False), (other, True)):
        assert site.call(guard, spiffe_binding=binding).allowed is allowed
        site.path.write_text(json.dumps([binding]))
        assert site.call(guard).allowed is allowed
        site.path.write_text("[]")


def test_what_takes_no_key_is_checked_when_the_file_is_read(tmp_path, caplog, monkeypatch):
    """How long it lasts, and its trust domain. The signature on the binding of
    an agent at a domain waits for its call."""
    site = _Site(tmp_path)
    good = spiffe.issue_binding(site.signer, "spiffe://example.org/billing")
    monkeypatch.setattr(spiffe, "MAX_BINDING_SECONDS", 20 * 365 * 86400)
    ten_years = spiffe.issue_binding(
        site.signer, "spiffe://example.org/billing", valid_seconds=10 * 365 * 86400
    )
    monkeypatch.undo()
    elsewhere = spiffe.issue_binding(site.signer, "spiffe://example.com/billing")
    unreadable = {**good, "issuer": "did:key:zJunk"}
    unreadable["credentialSubject"] = {**good["credentialSubject"], "id": "did:key:zJunk"}
    unreadable["proof"] = {**good["proof"], "verificationMethod": "did:key:zJunk#zJunk"}
    site.path.write_text(json.dumps([good]))
    options = {"trust_domains": ["example.org"]}
    held = spiffe.SpiffeBindings(site.path, **options)
    key = site.signer.get_public_key_multikey()
    for wrong, why in (
        (ten_years, spiffe.REASON_BINDING_TOO_LONG),
        (elsewhere, spiffe.REASON_TRUST_DOMAIN),
        (unreadable, spiffe.REASON_BINDING_KEY_UNRESOLVED),
    ):
        site.path.write_text(json.dumps([wrong]))
        with pytest.raises(spiffe.SpiffeError, match=why):
            spiffe.SpiffeBindings(site.path, **options)
        caplog.clear()
        site.path.write_text(json.dumps([wrong, good]))
        for _ in range(2):
            assert held.refusal(site.did, "spiffe://example.org/billing", issuer_key=key) is None
        assert len(_said(caplog, f"{why} (number 1 in")) == 1
        assert held.spiffe_ids(site.did) == ["spiffe://example.org/billing"]


def test_the_log_names_a_waiting_binding_that_does_not_verify_once(tmp_path, caplog):
    site, thief = _Site(tmp_path), _Site(tmp_path)
    forged = spiffe.issue_binding(thief.signer, "spiffe://example.org/other")
    site.path.write_text(json.dumps([forged]))
    guard = site.guard()
    for _ in range(3):
        assert site.call(guard, "spiffe://example.org/other").allowed is False
    said = _said(caplog, "does not count")
    assert len(said) == 1 and "binding_signature_invalid" in said[0]
    assert f"spiffe://example.org/other, by {site.did}" in said[0] and "vouch bind" in said[0]


def test_text_that_is_not_unicode_stops_only_its_own_binding(bindings_file):
    path, (alice, _bob), made = bindings_file
    broken = json.loads(json.dumps(made[1]))
    broken["credentialSubject"]["spiffeId"] = "spiffe://example.org/\ud800"
    held = spiffe.SpiffeBindings(path)
    path.write_text(json.dumps([broken, made[0]]))
    assert held.refusal(alice.did, "spiffe://example.org/alice") is None
    with pytest.raises(spiffe.SpiffeError):
        spiffe.parse_spiffe_id("spiffe://example.org/\ud800")


def test_a_file_that_is_too_large_is_not_read(bindings_file, monkeypatch):
    path, (alice, _bob), made = bindings_file
    held = spiffe.SpiffeBindings(path)
    monkeypatch.setattr(spiffe, "_MAX_BINDINGS_BYTES", 100)
    assert held.refusal(alice.did, "spiffe://example.org/alice") == spiffe.DETAIL_NO_BINDING
    with pytest.raises(ValueError, match="too large"):
        spiffe.SpiffeBindings(path)


def test_an_agent_signs_as_its_signer_does(tmp_path):
    """Wherever a helper takes the signer, it takes the Agent that holds it."""
    from vouch import AgentIdentity
    from vouch.integrations import a2a, mlflow
    from vouch.keys import generate_identity

    agent = AgentIdentity.from_keypair(generate_identity(post_quantum=True))
    card = {"name": "files", "url": "https://agent.example/a2a"}
    assert (
        a2a.sign_agent_card(agent, card, post_quantum=True)["vouchCredential"]["issuer"]
        == agent.did
    )
    model = tmp_path / "model.bin"
    model.write_bytes(b"weights")
    assert mlflow.sign_model(agent, str(model), post_quantum=True)["issuer"] == agent.did
    held = spiffe.SpiffeBindings([spiffe.issue_binding(agent, "spiffe://example.org/alice")])
    assert held.refusal(agent.did, "spiffe://example.org/alice") is None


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


def test_a_file_that_is_written_again_stays_the_same_file(at_home):
    """So a server in its group, or on its access list, still reads it, and one
    in a container that was given this file alone sees the change."""
    import os

    folder, run, did = at_home
    _workspace_file(folder)
    out = folder / "bindings.json"
    assert run("bind", "workspace.pem")[0] == 0
    out.chmod(0o640 if os.name == "posix" else 0o600)
    before = out.stat()
    (folder / "link.json").symlink_to(out)
    with open(out) as container:
        for held in ("[]", "[]" + " " * 9000):  # a shorter one and a longer one
            out.write_text(held)
            assert run("bind", "workspace.pem", "--out", "link.json")[0] == 0
            container.seek(0)
            seen = container.read()
            assert json.loads(seen)[0]["issuer"] == did and seen.endswith("]")
    after = out.stat()
    assert (after.st_ino, after.st_mode, after.st_gid) == (
        before.st_ino,
        before.st_mode,
        before.st_gid,
    )
    assert (folder / "link.json").is_symlink()


def test_a_full_disk_leaves_the_file_as_it_was(at_home, monkeypatch):
    import errno

    from vouch import cli

    folder, run, _did = at_home
    _workspace_file(folder)
    out = folder / "bindings.json"
    out.write_text("[]")

    def full(f, data):
        f.write(data[:7])
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(cli, "_write_all", full)
    code, _, said = run("bind", "workspace.pem")
    assert code == 1 and "No space left" in said and out.read_text() == "[]"


def test_two_commands_at_once_leave_one_whole_file(tmp_path):
    import subprocess
    import sys

    path = tmp_path / "grant.json"
    path.write_text("{}")
    program = (
        "import sys; from vouch import cli\n"
        "print('ready', flush=True); sys.stdin.readline()\n"
        "for n in range(150): cli._write_over(sys.argv[1], sys.argv[2] * int(sys.argv[3]))"
    )
    started = [
        subprocess.Popen(
            [sys.executable, "-c", program, str(path), letter, size],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        for letter, size in (("a", "9000"), ("b", "31"))
    ]
    for one in started:
        assert one.stdout.readline() == "ready\n"
    for one in started:
        one.stdin.write("go\n")
        one.stdin.flush()
    for one in started:
        one.communicate(timeout=60)
        assert one.returncode == 0
    assert path.read_text() in ("a" * 9000, "b" * 31)


def test_the_first_binding_says_that_one_file_holds_them_all(at_home):
    folder, run, _did = at_home
    _workspace_file(folder)
    first, second = (run("bind", "workspace.pem")[1] for _ in range(2))
    assert "One file holds all your agents" in first and "One file" not in second


def test_vouch_bind_writes_to_a_pipe(at_home):
    """``--out /dev/stdout | next command`` and ``--out >(command)``."""
    import os
    import subprocess
    import sys

    folder, _run, did = at_home
    _workspace_file(folder)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    done = subprocess.run(
        # Its own process has the real defaults, and this identity holds an
        # Ed25519 key alone.
        [
            sys.executable,
            "-m",
            "vouch.cli",
            "bind",
            "workspace.pem",
            "--out",
            "/dev/stdout",
            "--no-post-quantum",
        ],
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


def test_vouch_bind_adds_to_the_file_its_output_goes_to(at_home):
    """``{ vouch bind A --out /dev/stdout; vouch bind B --out /dev/stdout; } > all.json``"""
    import os
    import subprocess
    import sys

    folder, _run, _did = at_home
    env = {**os.environ, "PYTHONPATH": os.path.dirname(os.path.dirname(os.path.abspath(__file__)))}
    out = folder / "all.json"
    with open(out, "w") as handle:
        for name in ("alice", "bob"):
            words = ["bind", f"spiffe://example.org/{name}", "--out", "/dev/stdout"]
            # Its own process has the real defaults, and this identity holds
            # an Ed25519 key alone.
            words.append("--no-post-quantum")
            subprocess.run(
                [sys.executable, "-m", "vouch.cli", *words],
                cwd=folder,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=handle,
                stderr=subprocess.DEVNULL,
                timeout=60,
                check=True,
            )
    names = [one["credentialSubject"]["spiffeId"] for one in json.loads(out.read_text())]
    assert names == ["spiffe://example.org/alice", "spiffe://example.org/bob"]
    assert not [name for name in os.listdir(folder) if "deleted" in name]


def test_vouch_bind_reads_a_file_with_a_byte_order_mark(at_home):
    folder, run, _did = at_home
    assert run("bind", "spiffe://example.org/alice")[0] == 0
    path = folder / "bindings.json"
    path.write_bytes(b"\xef\xbb\xbf" + path.read_bytes())
    assert run("bind", "spiffe://example.org/bob")[0] == 0
    assert len(json.loads(path.read_text())) == 2


def test_vouch_bind_does_not_hold_the_folder_while_a_pipe_waits(at_home):
    import os
    import threading

    folder, run, _did = at_home
    pipe = folder / "pipe"
    os.mkfifo(pipe)
    from vouch.cli import main

    waiting = threading.Thread(
        target=main, args=(["bind", "spiffe://example.org/a", "--out", str(pipe)],), daemon=True
    )
    waiting.start()
    waiting.join(1)
    assert waiting.is_alive()
    begun = datetime.now()
    assert run("bind", "spiffe://example.org/b", "--out", str(folder / "b.json"))[0] == 0
    assert datetime.now() - begun < timedelta(seconds=5)
    assert json.loads(pipe.read_text())[0]["credentialSubject"]["spiffeId"].endswith("/a")
    waiting.join(10)
    assert not waiting.is_alive()


def test_a_guard_that_checks_no_workspace_refuses_a_call_that_names_one():
    from vouch import AgentIdentity
    from vouch.guard._engine import DETAIL_NO_WORKSPACE_CHECK
    from vouch.policy import resolve_policy

    agent = AgentIdentity(persist=False)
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


def test_a_file_in_shared_memory_is_a_file(at_home):
    """``/dev/shm`` holds files, though its name begins as a device's does."""
    import os
    import tempfile

    if not os.path.isdir("/dev/shm") or os.path.realpath("/dev/shm") != "/dev/shm":
        pytest.skip("no shared memory folder here")
    folder, run, did = at_home
    _workspace_file(folder)
    with tempfile.TemporaryDirectory(dir="/dev/shm") as shared:
        file = f"{shared}/bindings.json"
        for name, said in (("workspace.pem", "Wrote"), ("spiffe://example.org/bob", "Added to")):
            code, out, _ = run("bind", name, "--out", file)
            assert code == 0 and f"{said} {file}" in out
        assert len(spiffe.SpiffeBindings(file).spiffe_ids(did)) == 2


# The command runs in its own process, with the real defaults, so the
# identity init saves here holds its ML-DSA key.
@pytest.mark.post_quantum_default
def test_vouch_delegate_writes_the_grant_alone_to_a_pipe(at_home):
    import os
    import subprocess
    import sys

    from vouch import AgentIdentity

    folder, _run, did = at_home
    helper = AgentIdentity(persist=False).did
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    words = ["--to", helper, "--action", "read", "--resource", "reports", "--out", "/dev/stdout"]
    done = subprocess.run(
        [sys.executable, "-m", "vouch.cli", "delegate", *words],
        cwd=folder,
        env={**os.environ, "PYTHONPATH": root},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["issuer"] == did
    assert "written to: /dev/stdout" in done.stderr


# The command runs in its own process, with the real defaults, so the
# identity init saves here holds its ML-DSA key.
@pytest.mark.post_quantum_default
def test_what_goes_to_the_output_is_added_to_it(at_home):
    """``{ echo first; vouch delegate --out /dev/stdout; echo last; } > all.txt``
    and ``>> all.txt``."""
    import os
    import subprocess
    import sys

    from vouch import AgentIdentity

    folder, _run, did = at_home
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    words = ["delegate", "--to", AgentIdentity(persist=False).did, "--action", "read"]
    words += ["--resource", "reports", "--out"]
    everything = folder / "all.txt"
    for mode in ("w", "a"):
        for name in ("/dev/stdout", "/dev/fd/1", "/proc/self/fd/1"):
            if not os.path.exists(name):
                continue
            everything.write_text("before\n")
            with open(everything, mode) as out:
                out.write("first\n")
                out.flush()
                subprocess.run(
                    [sys.executable, "-m", "vouch.cli", *words, name],
                    cwd=folder,
                    env={**os.environ, "PYTHONPATH": root},
                    stdout=out,
                    stderr=subprocess.PIPE,
                    timeout=60,
                    check=True,
                )
                out.seek(0, 2)
                out.write("last\n")
            text = everything.read_text()
            start, end = ("first\n", "last\n") if mode == "w" else ("before\nfirst\n", "last\n")
            assert text.startswith(start) and text.endswith(end), (mode, name, text)
            assert json.loads(text[len(start) : -len(end)])["issuer"] == did
