"""vouch.guard_mcp / guard_tools / require_signed: one replay store per guarded server."""

import base64
import json

from vouch import multikey
from vouch.keys import generate_identity
from vouch.mcp_guard import guard_mcp, guard_tools, require_signed
from vouch.nonce import MemoryNonceTracker
from vouch.signer import Signer


def _identity():
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    did = "did:key:" + multikey.encode_ed25519_public(raw)
    return did, Signer(private_key=kp.private_key_jwk, did=did)


class FakeServer:
    def __init__(self):
        self.tools = {}

    def tool(self, *a, **k):
        def deco(fn):
            self.tools[fn.__name__] = fn
            return fn

        return deco


def _cred(signer):
    return signer.sign(intent={"action": "read", "target": "files", "resource": "reports/q3.txt"})


def _call(fn, cred):
    try:
        return fn(path="q3", vouch_credential=cred)
    except PermissionError as exc:
        return "REFUSED: " + str(exc)


def _server(did, **kw):
    server = guard_mcp(FakeServer(), trusted_dids=[did], allow_did_resolution=False, **kw)

    @server.tool()
    def read_file(path, *, vouch_credential=None):
        return "read " + path

    @server.tool()
    def delete_file(path, *, vouch_credential=None):
        return "deleted " + path

    return server


def test_a_credential_is_accepted_once_per_server_not_once_per_tool():
    did, signer = _identity()
    server = _server(did)
    cred = _cred(signer)
    assert _call(server.tools["read_file"], cred) == "read q3"
    assert "already used" in _call(server.tools["delete_file"], cred)
    assert "already used" in _call(server.tools["read_file"], cred)


def test_two_servers_have_separate_stores_unless_given_one():
    did, signer = _identity()
    a, b = _server(did), _server(did)
    cred = _cred(signer)
    assert _call(a.tools["read_file"], cred) == "read q3"
    assert _call(b.tools["read_file"], cred) == "read q3"
    shared = MemoryNonceTracker()
    c, d = _server(did, replay_store=shared), _server(did, replay_store=shared)
    cred2 = _cred(signer)
    assert _call(c.tools["read_file"], cred2) == "read q3"
    assert "already used" in _call(d.tools["read_file"], cred2)


def test_replay_store_false_turns_it_off():
    did, signer = _identity()
    server = _server(did, replay_store=False)
    cred = _cred(signer)
    assert _call(server.tools["read_file"], cred) == "read q3"
    assert _call(server.tools["delete_file"], cred) == "deleted q3"


def test_guard_tools_and_require_signed_share_a_store_across_their_tools():
    did, signer = _identity()
    read, delete = guard_tools(
        [
            lambda path, vouch_credential=None: "read",
            lambda path, vouch_credential=None: "deleted",
        ],
        trusted_dids=[did],
        allow_did_resolution=False,
    )
    cred = _cred(signer)
    assert _call(read, cred) == "read"
    assert "already used" in _call(delete, cred)

    store = MemoryNonceTracker()
    deco = require_signed([did], allow_did_resolution=False, replay_store=store)
    one = deco(lambda path, vouch_credential=None: "one")
    two = require_signed([did], allow_did_resolution=False, replay_store=store)(
        lambda path, vouch_credential=None: "two"
    )
    cred2 = _cred(signer)
    assert _call(one, cred2) == "one"
    assert "already used" in _call(two, cred2)


def test_module_docstring_describes_replay_protection():
    import vouch.mcp_guard as mod

    assert "does NOT provide replay protection" not in (mod.__doc__ or "")
    assert "accepted once" in " ".join((mod.__doc__ or "").split())


def test_untrusted_issuers_are_refused_before_verifying_or_remembering(monkeypatch):
    from vouch import did_web

    did, signer = _identity()
    stranger_did, stranger = _identity()
    store = MemoryNonceTracker(max_size=5)
    server = _server(did, replay_store=store)
    for i in range(10):
        cred = stranger.sign(intent={"action": "read", "target": "t", "resource": f"r{i}"})
        assert "not in trusted_dids" in _call(server.tools["read_file"], cred)
    assert store.stats["active"] == 0
    assert _call(server.tools["read_file"], _cred(signer)) == "read q3"

    fetched = []
    monkeypatch.setattr(did_web, "resolve_did_web_sync", lambda d, *a, **k: fetched.append(d))
    web = {
        "issuer": "did:web:evil.example",
        "proof": {"verificationMethod": "did:web:evil.example#k"},
    }
    online = guard_mcp(FakeServer(), trusted_dids=[did])

    @online.tool()
    def read_file(path, *, vouch_credential=None):
        return "read " + path

    assert "not in trusted_dids" in _call(online.tools["read_file"], json.dumps(web))
    assert fetched == []


def test_replay_store_true_means_one_store_for_the_server():
    did, signer = _identity()
    server = _server(did, replay_store=True)
    cred = _cred(signer)
    assert _call(server.tools["read_file"], cred) == "read q3"
    assert "already used" in _call(server.tools["delete_file"], cred)
