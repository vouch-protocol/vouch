"""Functional tests for the MCP signer server's tool surface.

``test_integration_mcp_smoke.py`` proves the tools *register*; this proves they *work*. Each
test drives a tool function directly (the same callables the MCP transport
dispatches to) and asserts on its string verdict, so a regression in a tool's
body -- not just its signature -- is caught.

The tools are thin wrappers over the ``vouch`` library primitives, so these
tests double as a contract check that the wiring (argument shapes, error
paths, output formatting) stays correct as those primitives evolve.
"""

import asyncio
import base64
import json
import os
import tempfile

import pytest

from vouch import generate_identity
from vouch.crypto.multikey import encode_ed25519_public


pytest.importorskip("mcp", reason="the MCP signer needs the MCP SDK (Python 3.10 or later)")


@pytest.fixture(autouse=True)
def _restore_environment(monkeypatch):
    """These tests set VOUCH_KEY and VOUCH_DID and point the server at a
    policy; put both back afterwards, for the tests that run next. Each test
    starts with no authority epochs published (kept in memory)."""
    from vouch.servers import mcp_signer

    for name in ("VOUCH_KEY", "VOUCH_DID"):
        monkeypatch.setenv(name, "")  # recorded, so it is put back afterwards
        monkeypatch.delenv(name)
    monkeypatch.setattr(mcp_signer, "_STATE_DIR", None)
    monkeypatch.setattr(mcp_signer, "_authority_epochs", {})
    yield
    mcp_signer._use_policy(None)


#: What the signing tools in these tests ask to sign. Every tool that signs
#: signs only what the rules file allows the server's own DID.
_SIGNING_RULES = [
    {"action": "charge", "target": "api.bank", "resource": "**"},
    {"action": "read", "target": "calendar", "resource": "**"},
    {"action": "create_session", "target": "session", "resource": "**"},
    {"action": "create_authority_state", "target": "authority-state", "resource": "**"},
    {"action": "disclose", "target": "doc://report", "resource": "**"},
]


#: The DID ``generate_identity("helper.example.com")`` gives. The delegate
#: tool hands a grant only to a DID the rules allow the same action.
_HELPER_DID = "did:web:helper.example.com"


@pytest.fixture()
def server_with_identity(tmp_path):
    """Configure a fresh identity and return the loaded MCP server module.

    Mirrors ``test_smoke.test_sign_and_verify_roundtrip``: set the env, reset
    the process-wide default signer so it re-resolves, then import the server.
    A rules file lets the server's DID sign what these tests ask for.
    """
    kp = generate_identity("agent.example.com")
    os.environ["VOUCH_KEY"] = kp.private_key_jwk
    os.environ["VOUCH_DID"] = kp.did

    from vouch.autosign import reset_default_signer

    reset_default_signer()

    from vouch.servers import mcp_signer as server

    rules = tmp_path / "signing-rules.json"
    rules.write_text(
        json.dumps(
            {
                "version": 1,
                # The delegate tests need grants turned on.
                "signing": {"allowGrants": True},
                "rules": [
                    {"did": kp.did, "allow": _SIGNING_RULES},
                    # The helper the delegate tests hand grants to.
                    {"did": _HELPER_DID, "allow": _SIGNING_RULES},
                ],
            }
        )
    )
    server._use_policy(str(rules))
    yield server, kp
    server._policy_cache.clear()


def _multikey_for(kp):
    x = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    return encode_ed25519_public(x)


# --- Tier 1: key hygiene and DID inspection ---------------------------------


def test_scan_flags_a_leaked_seed(server_with_identity):
    server, _ = server_with_identity
    out = server.scan("ED25519_PRIVATE_KEY=" + "0123456789abcdef" * 4)
    assert "LEAK RISK" in out
    assert "SEED_ENV_VAR" in out


def test_scan_reports_clean_text(server_with_identity):
    server, _ = server_with_identity
    assert server.scan("just an ordinary log line, nothing secret here") == (
        "CLEAN: no leaked key material detected."
    )


def _answer(server, tool, arguments):
    """What a client gets for a call, an error included."""
    try:
        return str(asyncio.run(server.mcp.call_tool(tool, arguments)))
    except Exception as error:  # noqa: BLE001 - its words are what is checked
        return f"{type(error).__name__}: {error}"


def test_scan_never_repeats_a_key(server_with_identity):
    """The key can come as text, as the JSON object itself, or under a name
    the tool does not have."""
    server, _ = server_with_identity
    pair = generate_identity("leaked.example.com")
    jwk = json.loads(pair.private_key_jwk)
    seed = "0123456789abcdef" * 4
    for arguments, found in (
        ({"text": pair.private_key_jwk}, True),
        ({"text": jwk}, True),
        ({"text": {"keys": [jwk]}}, True),
        ({"text": [f"ED25519_SEED={seed}"]}, True),
        ({"words": jwk}, False),
        ({"text": None, "words": pair.private_key_jwk}, False),
    ):
        said = _answer(server, "scan", arguments)
        assert ("LEAK RISK" in said) is found, said
        assert "CLEAN" not in said
        for start in range(len(jwk["d"]) - 5):
            assert jwk["d"][start : start + 6] not in said
        assert seed[:10] not in said


def test_an_argument_no_tool_can_read_is_not_repeated(server_with_identity):
    server, _ = server_with_identity
    key = json.loads(generate_identity("leaked.example.com").private_key_jwk)["d"]
    for tool in ("verify", "sign", "decode_did", "check_action", "get_identity"):
        for arguments in ({"no_such_name": key}, {"key": [key], "action": {"d": key}}):
            said = _answer(server, tool, arguments)
            for start in range(len(key) - 5):
                assert key[start : start + 6] not in said, tool


def _pasted_keys():
    """A private key in the forms a person pastes: JWK text, YAML or TOML, a
    private Multikey, a did:key made from it, a seed in a setting, a JWK cut
    short, and a bare "d" or seed, on its own or inside a larger argument.
    With the parts of each that must never come back."""
    import base64

    from vouch.keys import keyfile

    pair = generate_identity("leaked.example.com")
    d = json.loads(pair.private_key_jwk)["d"]
    seed = base64.urlsafe_b64decode(d + "=")
    multikey = keyfile.encode_secret("Ed25519", seed)
    forms = {
        "jwk": pair.private_key_jwk,
        "multikey": multikey,
        "did:key": "did:key:" + multikey,
        "seed": "ED25519_SEED=" + seed.hex(),
        "cut jwk": pair.private_key_jwk[:-5],
        "bare d": d,
        "bare seed": seed.hex(),
        # A bare key inside a larger argument.
        "d in a web address": "https://example.com/r?k=" + d,
        "d in quotes": '"' + d + '"',
        "d under another name": json.dumps({"key": d}),
        "seed under another name": json.dumps({"seed": seed.hex()}),
        "seed in a path": "/tmp/" + seed.hex() + ".txt",
        "seed with 0x": "0x" + seed.hex(),
        "d then more text": d + " was the key",
        "d split by a space": d[:20] + " " + d[20:],
        "seed in standard base64": base64.b64encode(seed).decode(),
        # A JWK written as YAML lines, which an answer then holds as "\\n".
        "flat yaml jwk": "kty: OKP\ncrv: Ed25519\nd: " + d + "\n",
        "toml jwk": '[jwk]\nkty = "OKP"\ncrv = "Ed25519"\nd = "' + d + '"\n',
    }
    return forms, [d, multikey[4:], seed.hex(), base64.b64encode(seed).decode()]


def test_no_tool_repeats_a_key_pasted_into_an_argument(server_with_identity):
    """Answers that succeed are checked too. A signed credential carries what
    the caller asked to sign, so it is left as it is."""
    server, _ = server_with_identity
    forms, secrets = _pasted_keys()
    for tool in server.mcp._tool_manager.list_tools():
        for name, spec in tool.parameters.get("properties", {}).items():
            kinds = [spec.get("type")] + [one.get("type") for one in spec.get("anyOf", [])]
            if "string" not in kinds:
                continue
            for form, value in forms.items():
                said = _answer(server, tool.name, {name: value})
                if '"proof"' in said:
                    continue
                for secret in secrets:
                    for start in range(0, len(secret) - 9):
                        part = secret[start : start + 10]
                        assert part not in said, (tool.name, name, form)


def test_a_reason_names_a_status_word_and_hides_anything_else(server_with_identity):
    server, _ = server_with_identity
    forms, secrets = _pasted_keys()
    for value in [*forms.values(), secrets[0], secrets[2]]:
        said = _answer(server, "check_authority_freshness", {"current_status": value})
        for secret in secrets:
            assert secret[:10] not in said
    said = _answer(server, "check_authority_freshness", {"current_status": secrets[2]})
    assert "status=other" in said
    said = _answer(server, "check_authority_freshness", {"current_status": "suspended"})
    assert "authority_status_not_active:status=suspended" in said


@pytest.mark.parametrize("tool", ["sign", "delegate", "disclose_ai_origin"])
def test_a_refusal_does_not_repeat_a_bare_key(server_with_identity, tool):
    server, _ = server_with_identity
    forms, secrets = _pasted_keys()
    arguments = {
        "sign": {"action": "pay", "target": "x", "resource": forms["bare d"]},
        "delegate": {"action": "pay", "target": "x", "resource": forms["bare d"]},
        "disclose_ai_origin": {"content_hash": forms["bare seed"]},
    }[tool]
    said = _answer(server, tool, arguments)
    assert "[hidden]" in said
    for secret in secrets:
        assert secret[:10] not in said and secret[-10:] not in said


def test_a_chain_of_signed_grants_comes_back_as_it_was_signed():
    """A signature can start with the letters a private Multikey starts with."""
    from vouch.servers import mcp_signer
    from vouch.tools.scan.finders import hide_secrets

    letters = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    signature = "z3u2" + "".join(letters[(n * 7) % 58] for n in range(84))
    grant = {"type": ["VerifiableCredential"], "proof": {"proofValue": signature}}
    chain = json.dumps([grant, grant], separators=(",", ":"))
    assert mcp_signer._signed(chain)
    assert mcp_signer._hiding_keys(lambda: chain)() == chain
    # Inside any other answer the signature is left as it is too.
    answer = json.dumps({"note": "made", "grant": grant})
    assert hide_secrets(answer) == answer
    # A list that is not all signed documents is not taken as signed.
    assert not mcp_signer._signed(json.dumps([grant, {"a": 1}]))
    assert not mcp_signer._signed("[]")


@pytest.mark.parametrize("form", ["multikey", "did:key", "seed", "bare seed", "bare d", "jwk"])
def test_the_signer_does_not_log_a_key_pasted_as_the_grant(form, monkeypatch, tmp_path):
    """FastMCP sets up its log handler before the server starts, holding the
    error stream of that time, or wrapping long lines. The grant's path is
    logged with any key in it hidden all the same."""
    import io
    import logging

    from vouch.servers import mcp_signer

    forms, secrets = _pasted_keys()
    monkeypatch.setenv("VOUCH_KEY", "ephemeral")
    monkeypatch.setenv("VOUCH_GRANT", str(tmp_path / forms[form]))
    early = io.StringIO()
    handler = logging.StreamHandler(early)
    logging.getLogger().addHandler(handler)
    handlers = [handler]
    try:
        try:
            from rich.console import Console
            from rich.logging import RichHandler

            wraps = RichHandler(console=Console(file=early, width=40))
            logging.getLogger().addHandler(wraps)
            handlers.append(wraps)
        except ImportError:
            pass
        monkeypatch.setattr(mcp_signer, "_main", lambda argv: mcp_signer._check_grant_at_startup())
        mcp_signer.main([])
    finally:
        for one in handlers:
            logging.getLogger().removeHandler(one)
    said = early.getvalue()
    assert "VOUCH_GRANT" in said
    flat = said.replace("\n", "").replace(" ", "").replace("│", "")
    for secret in secrets:
        for start in range(0, len(secret) - 9):
            assert secret[start : start + 10] not in said, form
        assert secret[:10] not in flat, form


@pytest.mark.parametrize("where", ["VOUCH_POLICY", "--policy"])
def test_the_signer_started_on_its_own_does_not_repeat_a_pasted_key(where, monkeypatch, capsys):
    from vouch.servers import mcp_signer

    forms, secrets = _pasted_keys()
    pasted = [forms[form] for form in ("jwk", "multikey", "did:key", "cut jwk")]
    for value in [*pasted, forms["multikey"][:-3]]:
        monkeypatch.delenv("VOUCH_POLICY", raising=False)
        if where == "VOUCH_POLICY":
            monkeypatch.setenv("VOUCH_POLICY", value)
            argv = []
        else:
            argv = ["--policy", value]
        with pytest.raises(SystemExit) as stop:
            mcp_signer.main(argv)
        assert stop.value.code == 2
        said = capsys.readouterr()
        assert "cannot start" in said.err
        for secret in secrets:
            for start in range(0, len(secret) - 9):
                assert secret[start : start + 10] not in said.err + said.out


def test_decode_did_reports_ed25519(server_with_identity):
    server, kp = server_with_identity
    mk = _multikey_for(kp)
    # Accept both the bare Multikey and the did:key form (with a fragment).
    for key in (mk, f"did:key:{mk}", f"did:key:{mk}#{mk}"):
        out = server.decode_did(key)
        assert "DECODED" in out
        assert "Ed25519" in out
        assert "32" in out


def test_decode_did_rejects_garbage(server_with_identity):
    server, _ = server_with_identity
    assert server.decode_did("not-a-multikey").startswith("REJECTED")


# --- Tier 2: authority, trust-over-time, transparency -----------------------


def test_delegate_issues_a_narrowed_grant(server_with_identity):
    server, _ = server_with_identity
    out = server.delegate(
        action="charge", target="api.bank", resource="invoices", valid_seconds=600
    )
    grant = json.loads(out)
    assert "VouchCredential" in grant["type"]
    assert grant["proof"]["cryptosuite"] == "eddsa-jcs-2022"


def _root_grant_to(did):
    """A root grant issued by another principal to ``did``."""
    from vouch import Signer

    principal = generate_identity("principal.example.com")
    signer = Signer(private_key=principal.private_key_jwk, did=principal.did)
    return signer.sign(
        {
            "action": "read",
            "target": "calendar",
            "resource": "https://calendar.example.com/team",
            "delegatee": did,
        },
        valid_seconds=3600,
    )


def test_delegate_with_parent_returns_a_grant_chain(server_with_identity):
    from vouch import grant_digest

    server, kp = server_with_identity
    root = _root_grant_to(kp.did)
    helper = generate_identity("helper.example.com")
    out = server.delegate(
        action="read",
        target="calendar",
        resource="https://calendar.example.com/team/standup",
        to=helper.did,
        valid_seconds=600,
        parent=json.dumps(root),
    )
    chain = json.loads(out)
    assert isinstance(chain, list) and len(chain) == 2
    assert chain[0] == root
    sub = chain[1]
    assert sub["issuer"] == kp.did
    assert "delegationChain" not in sub["credentialSubject"]
    assert sub["credentialSubject"]["parentGrantDigest"] == grant_digest(root)


def test_delegate_with_a_grant_chain_parent_extends_it(server_with_identity):
    from vouch import Signer, grant_chain, grant_digest

    server, kp = server_with_identity
    root = _root_grant_to(kp.did)
    helper = generate_identity("helper.example.com")
    first = json.loads(
        server.delegate(
            action="read",
            target="calendar",
            resource="https://calendar.example.com/team",
            to=helper.did,
            valid_seconds=600,
            parent=json.dumps(root),
        )
    )
    # The helper passes the grant on again, handing the chain it received.
    helper_signer = Signer(private_key=helper.private_key_jwk, did=helper.did)
    other = generate_identity("other.example.com")
    sub2 = helper_signer.sign(
        {
            "action": "read",
            "target": "calendar",
            "resource": "https://calendar.example.com/team/a",
            "delegatee": other.did,
        },
        valid_seconds=300,
        parent_credential=first,
    )
    chain = grant_chain(first, sub2)
    assert [g["issuer"] for g in chain][0] == root["issuer"]
    assert len(chain) == 3
    assert chain[2]["credentialSubject"]["parentGrantDigest"] == grant_digest(chain[1])


def test_delegate_with_parent_requires_a_delegatee(server_with_identity):
    server, kp = server_with_identity
    root = _root_grant_to(kp.did)
    out = server.delegate(
        action="read",
        target="calendar",
        resource="https://calendar.example.com/team",
        parent=json.dumps(root),
    )
    assert out.startswith("Error")
    assert "'to' is required" in out


def test_delegate_refuses_a_parent_that_names_someone_else(server_with_identity):
    server, _ = server_with_identity
    stranger = generate_identity("stranger.example.com")
    root = _root_grant_to(stranger.did)
    helper = generate_identity("helper.example.com")
    out = server.delegate(
        action="read",
        target="calendar",
        resource="https://calendar.example.com/team",
        to=helper.did,
        parent=json.dumps(root),
    )
    assert out.startswith("Error")


def test_delegate_refuses_a_lone_sub_grant_as_parent(server_with_identity):
    server, kp = server_with_identity
    root = _root_grant_to(kp.did)
    helper = generate_identity("helper.example.com")
    chain = json.loads(
        server.delegate(
            action="read",
            target="calendar",
            resource="https://calendar.example.com/team",
            to=helper.did,
            valid_seconds=600,
            parent=json.dumps(root),
        )
    )
    out = server.delegate(
        action="read",
        target="calendar",
        resource="https://calendar.example.com/team",
        to=helper.did,
        parent=json.dumps(chain[1]),
    )
    assert out.startswith("Error")


def test_delegate_refuses_a_parent_that_is_not_json(server_with_identity):
    server, _ = server_with_identity
    helper = generate_identity("helper.example.com")
    out = server.delegate(
        action="read", target="calendar", resource="x", to=helper.did, parent="not json"
    )
    assert out.startswith("Error")
    out = server.delegate(
        action="read", target="calendar", resource="x", to=helper.did, parent="42"
    )
    assert out.startswith("Error")


@pytest.mark.parametrize("parent", ["", "   "])
def test_delegate_refuses_an_empty_parent(server_with_identity, parent):
    """An empty parent is an error, never a silent root grant."""
    server, _ = server_with_identity
    helper = generate_identity("helper.example.com")
    out = server.delegate(
        action="read",
        target="calendar",
        resource="https://calendar.example.com/team",
        to=helper.did,
        parent=parent,
    )
    assert out == "Error issuing delegation: 'parent' must be a grant or a list of grants."


def test_delegate_reads_the_parent_with_the_bounded_loader(server_with_identity):
    server, _ = server_with_identity
    helper = generate_identity("helper.example.com")
    out = server.delegate(
        action="read",
        target="calendar",
        resource="x",
        to=helper.did,
        parent="[" * 100000 + "]" * 100000,
    )
    assert out.startswith("Error issuing delegation: 'parent' must be a grant")
    assert "nested too deeply" in out


def test_verify_notes_a_sub_grant(server_with_identity, monkeypatch):
    from vouch import Signer

    server, kp = server_with_identity
    principal = generate_identity()
    root = Signer(private_key=principal.private_key_jwk, did=principal.did).sign(
        {
            "action": "read",
            "target": "calendar",
            "resource": "https://calendar.example.com/team",
            "delegatee": kp.did,
        },
        valid_seconds=3600,
    )
    helper = generate_identity("helper.example.com")
    chain = json.loads(
        server.delegate(
            action="read",
            target="calendar",
            resource="https://calendar.example.com/team",
            to=helper.did,
            valid_seconds=600,
            parent=json.dumps(root),
        )
    )
    # The server checks a grant it issued under its own did:web with its own key.
    out = server.verify(json.dumps(chain[1]))
    assert out.startswith("VERIFIED")
    assert out.endswith("\n  This is a sub-grant: verify it with its grant chain.")
    # The principal is not a trusted issuer here, and naming it for one check
    # does not make it one.
    out = server.verify(json.dumps(chain[0]))
    assert out.startswith("UNTRUSTED ISSUER")
    out = server.verify(json.dumps(chain[0]), trusted_issuers=principal.did)
    assert out.startswith("UNTRUSTED ISSUER")
    # The operator trusts it: the root grant verifies, with no sub-grant line.
    server._amend_policy(trust={"issuers": principal.did})
    out = server.verify(json.dumps(chain[0]), trusted_issuers=principal.did)
    assert out.startswith("VERIFIED")
    assert "sub-grant" not in out


def test_verify_on_a_grant_chain_says_what_to_pass(server_with_identity):
    server, kp = server_with_identity
    principal = generate_identity("principal.example.com")
    from vouch import Signer

    root = Signer(private_key=principal.private_key_jwk, did=principal.did).sign(
        {
            "action": "read",
            "target": "calendar",
            "resource": "https://calendar.example.com/team",
            "delegatee": kp.did,
        },
        valid_seconds=3600,
    )
    out = server.verify(json.dumps([root]))
    assert out == (
        "REJECTED: the credential must be a JSON object\n"
        "  This is a JSON list, such as a grant chain. A grant chain is checked when you use "
        "it: pass it to `delegate` as `parent`, or sign under it. To check it by itself, run "
        "`vouch verify chain.json` in a terminal."
    )


def test_check_action_allows_and_denies(server_with_identity, tmp_path):
    server, kp = server_with_identity
    rules = tmp_path / "rules.json"
    rules.write_text(
        json.dumps(
            {
                "version": 1,
                "rules": [
                    {
                        "did": kp.did,
                        "allow": [
                            {
                                "action": "read_file",
                                "target": "filesystem",
                                "resource": "reports/**",
                            }
                        ],
                    }
                ],
            }
        )
    )
    server._use_policy(str(rules))
    try:
        allowed = server.check_action("read_file", "filesystem", "reports/q3.txt", kp.did)
        assert allowed.startswith("ALLOW")
        assert server.check_action("write_file", "filesystem", "reports/q3.txt", kp.did).startswith(
            "DENY"
        )
        assert server.check_action("read_file", "filesystem", "secrets/key", kp.did).startswith(
            "DENY"
        )
        stranger = server.check_action(
            "read_file", "filesystem", "reports/q3.txt", "did:web:stranger.example"
        )
        assert stranger == server.with_help("DENY: unknown did")
    finally:
        server._use_policy(None)


def test_check_trust_passes_a_fresh_live_pass(server_with_identity):
    server, _ = server_with_identity
    live_pass = server.create_session("calendar", valid_seconds=3600)
    # A brand-new live pass's trust is ~1.0, comfortably above 0.5.
    assert server.check_trust(live_pass, threshold=0.5).startswith("ALLOW")
    # No trust can exceed the initial 1.0, so a threshold above it must deny.
    assert server.check_trust(live_pass, threshold=1.5).startswith("DENY")


def test_authority_state_roundtrips_through_build_and_verify(server_with_identity):
    server, kp = server_with_identity
    out = server.create_authority_state(7)
    credential = json.loads(out)
    assert "AuthorityState" in credential["type"]
    assert credential["credentialSubject"]["authorityEpoch"] == 7
    assert credential["credentialSubject"]["status"] == "active"
    assert credential["proof"]["cryptosuite"] == "eddsa-jcs-2022"

    verdict = server.verify_authority_state(out, _multikey_for(kp))
    assert "VERIFIED" in verdict
    assert "epoch:   7" in verdict
    assert "status:  active" in verdict


def test_authority_state_rejects_a_foreign_key(server_with_identity):
    server, _ = server_with_identity
    out = server.create_authority_state(1)
    other = generate_identity("other.example.com")
    assert server.verify_authority_state(out, _multikey_for(other)).startswith("REJECTED")


def test_check_authority_freshness_denies_a_stale_epoch(server_with_identity):
    server, _ = server_with_identity
    # The authority bumped its epoch to 7; a live pass minted under 5 is stale, so
    # a sensitive action is refused even though its time-decay trust still passes.
    out = server.check_authority_freshness(tier="sensitive", live_pass_epoch=5, last_seen_epoch=7)
    assert out.startswith("DENY")
    assert "authority_epoch_stale:seen=7,live_pass=5" in out


def test_check_authority_freshness_allows_a_current_epoch(server_with_identity):
    server, _ = server_with_identity
    out = server.check_authority_freshness(tier="sensitive", live_pass_epoch=7, last_seen_epoch=7)
    assert out.startswith("ALLOW")
    # A routine action never consults authority state at all.
    assert server.check_authority_freshness(tier="routine").startswith("ALLOW")


def test_check_authority_freshness_critical_needs_a_live_cosign(server_with_identity):
    server, _ = server_with_identity
    denied = server.check_authority_freshness(tier="critical", live_pass_epoch=7, last_seen_epoch=7)
    assert denied.startswith("DENY")
    assert "live_cosign_required" in denied

    allowed = server.check_authority_freshness(
        tier="critical", live_pass_epoch=7, last_seen_epoch=7, live_cosign_ok=True
    )
    assert allowed.startswith("ALLOW")


def test_check_authority_freshness_denies_a_suspended_authority(server_with_identity):
    server, _ = server_with_identity
    out = server.check_authority_freshness(
        tier="sensitive", live_pass_epoch=7, last_seen_epoch=7, current_status="suspended"
    )
    assert out.startswith("DENY")
    assert "authority_status_not_active:status=suspended" in out


def test_disclose_ai_origin_signs_a_verifiable_credential(server_with_identity):
    server, kp = server_with_identity
    out = server.disclose_ai_origin("sha256:abc123", content_ref="doc://report")
    cred = json.loads(out)
    assert cred["proof"]["cryptosuite"] == "eddsa-jcs-2022"
    # The tool's own verify path accepts what it just signed: for its own
    # did:web, which is not published anywhere, it uses its own key.
    assert server.verify(out).startswith("VERIFIED")
    # Each credential verifies once.
    assert server.verify(out) == server.with_help("REJECTED: this credential was already used")


# --- Tier 3: accountability -------------------------------------------------


def test_reputation_scores_from_outcomes(server_with_identity):
    server, _ = server_with_identity
    events = json.dumps(
        [
            {"outcome": "success"},
            {"outcome": "success"},
            {"outcome": "failure", "reason": "timeout"},
        ]
    )
    out = asyncio.run(server.reputation("did:web:peer.example.com", events))
    assert "REPUTATION" in out
    assert "total actions: 3" in out
    assert "66.67%" in out  # 2 of 3 succeeded


def test_reputation_rejects_non_array(server_with_identity):
    server, _ = server_with_identity
    out = asyncio.run(server.reputation("did:web:peer.example.com", '{"not":"a list"}'))
    assert out.startswith("Error")


def test_attribute_summarizes_and_blames(server_with_identity):
    server, _ = server_with_identity
    from vouch.profiles.media.attribution import AttributionSession
    from vouch.signer import Signer

    ai = generate_identity("ai.example.com")
    human = Signer.from_keypair(generate_identity("human.example.com"))

    workdir = tempfile.mkdtemp()
    session = AttributionSession(
        workdir,
        ai_did=ai.did,
        ai_private_key_jwk=ai.private_key_jwk,
        ai_public_key_jwk=ai.public_key_jwk,
        model="test-model",
    )
    session.record_edit("hello.py", after_content="print('ai wrote this')\n", before_content="")
    manifest = session.finalize(files={"hello.py": "print('ai wrote this')\n"}, human_signer=human)
    manifest_json = json.dumps(manifest)

    summary = server.attribute(manifest_json)
    assert "SUMMARY" in summary
    assert "aiPercent" in summary

    blame = server.attribute(manifest_json, path="hello.py")
    assert "BLAME hello.py" in blame
    assert "ai-assistant" in blame


# --- Tier 8: robotics verify-side tools --------------------------------------


SCOPE_JSON = json.dumps(
    {
        "maxForceN": 80.0,
        "maxSpeedMps": 1.5,
        "maxSpeedNearHumansMps": 0.5,
        "allowedZones": ["cell-3"],
    }
)

CONFORMANCE_CREDENTIALS = json.dumps(
    [
        {
            "type": ["VerifiableCredential", "RobotIdentityCredential"],
            "credentialSubject": {
                "id": "did:web:r",
                "make": "Acme",
                "model": "AR-7",
                "serial": "SN-1",
                "hardwareRoot": {"kind": "TPM"},
            },
        },
        {
            "type": ["VerifiableCredential", "ModelProvenanceAttestation"],
            "credentialSubject": {
                "id": "did:web:r",
                "vla": {
                    "modelName": "M",
                    "weightsHash": "uW",
                    "safetyPolicy": "uP",
                    "configHash": "uC",
                },
            },
        },
        {
            "type": ["VerifiableCredential", "PhysicalCapabilityScope"],
            "credentialSubject": {
                "id": "did:web:r",
                "physicalScope": {
                    "maxForceN": 80.0,
                    "maxSpeedMps": 1.5,
                    "maxSpeedNearHumansMps": 0.5,
                    "allowedZones": ["cell-3"],
                },
            },
        },
        {
            "type": ["VerifiableCredential", "RobotSafetyRecordCredential"],
            "credentialSubject": {"id": "did:web:r", "totalEvents": 2, "logHead": "uHEAD"},
        },
        {
            "type": ["VerifiableCredential", "KillSwitchCredential"],
            "credentialSubject": {
                "id": "did:web:r",
                "command": "emergency_stop",
                "reason": "operator stop capability",
                "issuedBy": "did:web:authority.example.com",
            },
        },
    ]
)


def _signed_scope(**overrides):
    from vouch.profiles.robotics import build_physical_scope_credential
    from vouch.signer import Signer

    issuer = generate_identity("fleet-ops.example.com")
    scope = json.loads(SCOPE_JSON)
    scope.update(overrides)
    cred = build_physical_scope_credential(
        Signer.from_keypair(issuer),
        subject_did="did:web:r",
        max_force_n=scope.get("maxForceN"),
        max_speed_mps=scope.get("maxSpeedMps"),
        max_speed_near_humans_mps=scope.get("maxSpeedNearHumansMps"),
        allowed_zones=scope.get("allowedZones"),
    )
    return issuer, json.dumps(cred)


def test_robot_check_action_allows_and_denies(server_with_identity):
    server, _ = server_with_identity
    issuer, cred = _signed_scope()
    key, did = issuer.public_key_jwk, issuer.did

    ok = server.robot_check_action(
        cred,
        json.dumps({"forceN": 20.0, "speedMps": 0.3, "nearHumans": True, "zone": "cell-3"}),
        key,
        did,
    )
    assert ok.startswith("ALLOW")

    sprint = server.robot_check_action(
        cred, json.dumps({"speedMps": 2.5, "nearHumans": True, "zone": "cell-3"}), key, did
    )
    assert sprint.startswith("DENY")
    assert "speed_exceeded" in sprint

    zone = server.robot_check_action(
        cred, json.dumps({"speedMps": 0.5, "zone": "loading-bay"}), key, did
    )
    assert zone.startswith("DENY")
    assert "zone_not_allowed" in zone


@pytest.mark.parametrize(
    "action",
    [
        '{"speedMps":0.3,"speedMps":2.5,"nearHumans":true,"zone":"cell-3"}',
        '{"speedMps":2.5,"speedMps":0.3,"nearHumans":true,"zone":"cell-3"}',
        '{"speedMps":0.3,"\\u0073peedMps":2.5,"nearHumans":true,"zone":"cell-3"}',
    ],
)
def test_robot_check_action_refuses_an_action_that_names_a_value_twice(
    server_with_identity, action
):
    server, _ = server_with_identity
    issuer, cred = _signed_scope()
    refused = 'REJECTED: action_json names "speedMps" twice'
    assert server.robot_check_action(cred, action, issuer.public_key_jwk, issuer.did) == refused
    # The same for a client, whose text the server reads before the tool does.
    sent = {
        "scope_json": cred,
        "action_json": action,
        "issuer_public_key": issuer.public_key_jwk,
        "issuer_did": issuer.did,
    }
    assert refused in str(asyncio.run(server.mcp.call_tool("robot_check_action", sent)))


def test_robot_check_action_refuses_unsigned_scopes_and_odd_actions(server_with_identity):
    server, _ = server_with_identity
    issuer, cred = _signed_scope()
    key, did = issuer.public_key_jwk, issuer.did
    # an unsigned scope object, or an unsigned credential shell, is never used
    assert server.robot_check_action(SCOPE_JSON, "{}", key, did).startswith("REJECTED")
    forged = json.loads(cred)
    forged["credentialSubject"]["physicalScope"]["maxForceN"] = 5000
    assert server.robot_check_action(json.dumps(forged), "{}", key, did).startswith("REJECTED")
    # a did:web issuer with a bare key is refused
    assert server.robot_check_action(cred, "{}", key).startswith("REJECTED")
    # unknown keys, NaN, a string boolean
    assert server.robot_check_action(cred, '{"forcen": 9999}', key, did).startswith("REJECTED")
    assert server.robot_check_action(cred, '{"forceN": NaN}', key, did).startswith("REJECTED")
    assert server.robot_check_action(
        cred, '{"speedMps": 0.1, "nearHumans": "true"}', key, did
    ).startswith("REJECTED")


def test_robot_check_conformance_reports_conforms_and_gaps(server_with_identity):
    server, _ = server_with_identity

    out = server.robot_check_conformance(CONFORMANCE_CREDENTIALS, "eu-ai-act-high-risk")
    assert out.startswith("CONFORMS: 5/5")

    # The same set carries no heartbeat motion digest, so ISO/TS 15066 reports
    # the open monitoring clause.
    gaps = server.robot_check_conformance(CONFORMANCE_CREDENTIALS, "iso-ts-15066")
    assert gaps.startswith("GAPS: 2/3")
    assert "[GAP]" in gaps

    assert server.robot_check_conformance(CONFORMANCE_CREDENTIALS, "no-such-profile").startswith(
        "Error"
    )


def test_robot_conformance_attestation_roundtrip(server_with_identity):
    server, _ = server_with_identity
    from vouch.profiles.robotics import build_conformance_attestation, check_conformance
    from vouch.signer import Signer

    assessor = generate_identity("assessor.example.com")
    other = generate_identity("other.example.com")
    report = check_conformance(json.loads(CONFORMANCE_CREDENTIALS), "eu-ai-act-high-risk")
    attestation = build_conformance_attestation(
        Signer.from_keypair(assessor), robot_did="did:web:r", report=report
    )

    out = server.robot_verify_conformance_attestation(
        json.dumps(attestation), assessor.public_key_jwk, assessor.did
    )
    assert out.startswith("VALID")
    assert "eu-ai-act-high-risk" in out

    wrong = server.robot_verify_conformance_attestation(
        json.dumps(attestation), other.public_key_jwk, assessor.did
    )
    assert wrong.startswith("INVALID")
    # A did:web assessor with a bare key (no issuer_did) is never accepted.
    bare = server.robot_verify_conformance_attestation(
        json.dumps(attestation), assessor.public_key_jwk
    )
    assert bare.startswith("INVALID")

    tampered = json.loads(json.dumps(attestation))
    tampered["credentialSubject"]["report"]["conforms"] = False
    assert server.robot_verify_conformance_attestation(
        json.dumps(tampered), assessor.public_key_jwk, assessor.did
    ).startswith("INVALID")


def test_robot_verify_credential(server_with_identity):
    server, _ = server_with_identity
    from vouch.profiles.robotics import build_physical_scope_credential
    from vouch.signer import Signer

    robot = generate_identity("robot.example.com")
    other = generate_identity("other.example.com")
    credential = build_physical_scope_credential(
        Signer.from_keypair(robot), subject_did=robot.did, max_force_n=80.0
    )

    ok = server.robot_verify_credential(
        json.dumps(credential), robot.public_key_jwk, issuer_did=robot.did
    )
    assert ok.startswith("VALID")
    assert "PhysicalCapabilityScope" in ok

    bad = server.robot_verify_credential(
        json.dumps(credential), other.public_key_jwk, issuer_did=robot.did
    )
    assert bad.startswith("INVALID")
    # The key is named for another DID than the credential's issuer: refused.
    misnamed = server.robot_verify_credential(
        json.dumps(credential), other.public_key_jwk, issuer_did=other.did
    )
    assert misnamed.startswith("INVALID")
