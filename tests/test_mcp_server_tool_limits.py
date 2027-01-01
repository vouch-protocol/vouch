"""MCP signer server tools: where keys come from, what trusted_issuers can do,
and the bounds on values the model chooses inside what the server signs."""

from __future__ import annotations

import json
import logging
import os

import pytest

pytest.importorskip("mcp", reason="MCP SDK not installed")

from vouch import Signer  # noqa: E402
from vouch.did import web as did_web
from vouch.autosign import reset_default_signer  # noqa: E402
from vouch.servers import mcp_signer as notary


def _verdict(out):
    """The verdict without the help line the server adds after a refusal."""
    return out.split(f"\n{notary.HELP_PREFIX}")[0]


from vouch.keys import generate_identity  # noqa: E402

INTENT = {"action": "transfer", "target": "bank", "resource": "acct/ops"}


def _identity(domain=None):
    ident = generate_identity(domain) if domain else generate_identity()
    return ident, Signer(private_key=ident.private_key_jwk, did=ident.did)


def _multikey(ident) -> str:
    return Signer(private_key=ident.private_key_jwk, did=ident.did).get_public_key_multikey()


@pytest.fixture
def own(monkeypatch, tmp_path):
    """This server's did:key identity, no rules, no trusted issuers, and no
    network: a did:web document is never fetched."""
    ident, signer = _identity()
    _use_identity(monkeypatch, ident)
    monkeypatch.setattr(notary, "_STATE_DIR", None)
    # These tests check fixed moments, so the operator allows a caller's time.
    monkeypatch.setattr(notary, "_ALLOW_CALLER_TIME", True)
    notary._use_policy(None)

    def no_fetch(did, timeout=None):
        raise ValueError("no network in this test")

    monkeypatch.setattr(did_web, "resolve_did_web_sync", no_fetch)
    yield ident.did, signer, tmp_path
    reset_default_signer()
    notary._policy_cache.clear()


def _claiming(other: Signer, did: str) -> dict:
    """A credential that names ``did`` as its issuer, signed with ``other``'s
    key (a Signer will not make one for a did:key that is not its own)."""
    from vouch.crypto import data_integrity

    cred = other.sign(INTENT)
    del cred["proof"]
    cred["issuer"] = did
    vm = f"{did}#{did.split(':')[-1]}"
    cred["proof"] = data_integrity.build_proof(cred, other._raw_priv, vm)
    return cred


def _use_identity(monkeypatch, ident):
    monkeypatch.setenv("VOUCH_KEY", ident.private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", ident.did)
    reset_default_signer()


def _rules(monkeypatch, tmp_path, blocks):
    """Write ``{did: allow}`` as the server's rules file."""
    path = tmp_path / "rules.json"
    rules = [{"did": did, "allow": allow} for did, allow in blocks.items()]
    # The delegate tool issues grants only with signing.allowGrants on.
    policy = {"version": 1, "signing": {"allowGrants": True}, "rules": rules}
    path.write_text(json.dumps(policy))
    notary._use_policy(str(path))


def _refusal(out):
    try:
        value = json.loads(out)
    except ValueError:
        return None
    return value if isinstance(value, dict) and value.get("error") == "refused" else None


# ---------------------------------------------------------------------------
# verify: the issuer's key never comes from the caller
# ---------------------------------------------------------------------------


def test_verify_does_not_use_a_caller_key_for_a_did_web_issuer(own, monkeypatch):
    notary._amend_policy(trust={"issuers": "did:web:bank.example"})
    other, _ = _identity()
    claimed = Signer(private_key=other.private_key_jwk, did="did:web:bank.example")
    cred = json.dumps(claimed.sign(INTENT, valid_seconds=300))
    out = notary.verify(cred, public_key=_multikey(other))
    assert out.startswith("REJECTED")
    assert _verdict(out).endswith(f"\n  note: {notary.KEY_NOT_USED_NOTE}")
    out = notary.verify(cred, public_key=other.public_key_jwk)
    assert out.startswith("REJECTED")


def test_verify_takes_a_caller_key_only_when_the_did_key_encodes_it(own, monkeypatch):
    issuer, signer = _identity()
    notary._amend_policy(trust={"issuers": issuer.did})
    other, other_signer = _identity()
    # The key the did:key encodes: used, nothing to note.
    out = notary.verify(json.dumps(signer.sign(INTENT)), public_key=_multikey(issuer))
    assert out.startswith("VERIFIED") and "note:" not in out
    # Another key: not used; the did:key's own key verifies it.
    out = notary.verify(json.dumps(signer.sign(INTENT)), public_key=_multikey(other))
    assert out.startswith("VERIFIED")
    assert _verdict(out).endswith(f"\n  note: {notary.KEY_NOT_USED_NOTE}")
    # A credential naming the did:key but signed with another key, with that
    # other key given: refused.
    claimed = _claiming(other_signer, issuer.did)
    out = notary.verify(json.dumps(claimed), public_key=_multikey(other))
    assert out.startswith("REJECTED")
    assert _verdict(out).endswith(notary.KEY_NOT_USED_NOTE)


def test_verify_checks_its_own_did_web_credentials_with_its_own_key(own, monkeypatch):
    me, mine = _identity("notary.example")
    _use_identity(monkeypatch, me)
    out = notary.verify(json.dumps(mine.sign(INTENT)))
    assert out.startswith("VERIFIED") and "note:" not in out
    # The same DID, signed with some other key, does not verify, whatever key
    # the caller passes.
    other, _ = _identity()
    claimed = Signer(private_key=other.private_key_jwk, did=me.did)
    out = notary.verify(json.dumps(claimed.sign(INTENT)), public_key=_multikey(other))
    assert out.startswith("REJECTED")
    assert _verdict(out).endswith(notary.KEY_NOT_USED_NOTE)


# ---------------------------------------------------------------------------
# verify: trusted_issuers only narrows
# ---------------------------------------------------------------------------


def test_verify_trusted_issuers_adds_no_trust_without_the_operator_list(own):
    _, presenter = _identity()
    cred = json.dumps(presenter.sign(INTENT))
    assert notary.verify(cred).startswith("UNTRUSTED ISSUER")
    out = notary.verify(cred, trusted_issuers=presenter.did)
    assert out.startswith("UNTRUSTED ISSUER")


def test_verify_trusted_issuers_narrows_the_operator_list(own, monkeypatch):
    a, signer_a = _identity()
    b, signer_b = _identity()
    notary._amend_policy(trust={"issuers": f"{a.did},{b.did}"})
    out = notary.verify(json.dumps(signer_b.sign(INTENT)), trusted_issuers=a.did)
    assert out.startswith("UNTRUSTED ISSUER")
    out = notary.verify(json.dumps(signer_a.sign(INTENT)), trusted_issuers=a.did)
    assert out.startswith("VERIFIED")


def test_verify_trusted_issuers_narrows_a_chain_from_a_trusted_root(own, monkeypatch):
    root, _ = _identity()
    _, agent = _identity()
    notary._amend_policy(trust={"roots": root.did})
    cred = agent.sign(INTENT)
    cred["credentialSubject"]["delegationChain"] = [{"issuer": root.did, "subject": agent.did}]
    text = json.dumps(cred)
    # The chain starts at a trusted root, so the credential is checked (and
    # refused for its incomplete chain), not turned away as untrusted.
    assert not notary.verify(text).startswith("UNTRUSTED ISSUER")
    # Narrowed to some other DID, the trusted root no longer counts.
    _, other = _identity()
    out = notary.verify(text, trusted_issuers=other.did)
    assert out.startswith("UNTRUSTED ISSUER")


# ---------------------------------------------------------------------------
# verify: a credential with no issuer is malformed
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "credential", [{}, {"issuer": ""}, {"issuer": "bank.example"}, {"issuer": {"id": 5}}]
)
def test_verify_says_a_credential_with_no_issuer_is_malformed(own, credential):
    out = notary.verify(json.dumps(credential))
    assert out == notary.with_help("REJECTED: the credential is malformed (it names no issuer DID)")


# ---------------------------------------------------------------------------
# create_session: the decay rate and starting trust are bounded
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "decay_lambda",
    [0, 0.0, -0.5, float("nan"), float("inf"), 1.5, True, 10**400],
    ids=["0", "0.0", "negative", "nan", "inf", "above-1", "bool", "huge-int"],
)
def test_create_session_refuses_a_decay_rate_out_of_range(own, monkeypatch, decay_lambda):
    did, _, tmp_path = own
    _rules(
        monkeypatch,
        tmp_path,
        {did: [{"action": "create_session", "target": "session", "resource": "**"}]},
    )
    out = notary.create_session("calendar", valid_seconds=60, decay_lambda=decay_lambda)
    assert out.startswith("Error: decay_lambda must be a number greater than 0")


@pytest.mark.parametrize("initial_trust", [1.5, -0.1, float("nan"), float("inf"), False])
def test_create_session_refuses_a_starting_trust_out_of_range(own, monkeypatch, initial_trust):
    did, _, tmp_path = own
    _rules(
        monkeypatch,
        tmp_path,
        {did: [{"action": "create_session", "target": "session", "resource": "**"}]},
    )
    out = notary.create_session("calendar", valid_seconds=60, initial_trust=initial_trust)
    assert out == "Error: initial_trust must be a number from 0 to 1."


def test_create_session_signs_values_in_range(own, monkeypatch):
    did, _, tmp_path = own
    _rules(
        monkeypatch,
        tmp_path,
        {did: [{"action": "create_session", "target": "session", "resource": "**"}]},
    )
    live_pass = json.loads(
        notary.create_session("calendar", valid_seconds=60, decay_lambda=1, initial_trust=0)
    )
    assert live_pass["credentialSubject"]["decayLambda"] == 1
    assert live_pass["credentialSubject"]["initialTrust"] == 0


# ---------------------------------------------------------------------------
# create_authority_state: the epoch moves forward one step; status is a rule
# ---------------------------------------------------------------------------

_STATE_RULE = {"action": "create_authority_state", "target": "authority-state", "resource": "**"}


def _epoch(out) -> int:
    return json.loads(out)["credentialSubject"]["authorityEpoch"]


def test_create_authority_state_epoch_only_moves_forward_one_step(own, monkeypatch):
    did, _, tmp_path = own
    _rules(monkeypatch, tmp_path, {did: [_STATE_RULE]})
    assert _epoch(notary.create_authority_state(7)) == 7
    for stale in (7, 6, 0):
        out = notary.create_authority_state(stale)
        assert out.startswith("Error: authority_epoch must be greater than 7"), out
    out = notary.create_authority_state(9)
    assert out.startswith("Error: authority_epoch may be at most 8"), out
    assert _epoch(notary.create_authority_state(8, status="suspended")) == 8
    # Each subject keeps its own count.
    other, _ = _identity()
    assert _epoch(notary.create_authority_state(3, subject_did=other.did)) == 3
    assert notary.create_authority_state(5, subject_did=other.did).startswith("Error")


def test_create_authority_state_step_is_an_operator_setting(own, monkeypatch):
    did, _, tmp_path = own
    _rules(monkeypatch, tmp_path, {did: [_STATE_RULE]})
    assert _epoch(notary.create_authority_state(1)) == 1
    notary._amend_policy(freshness={"authorityEpochMaxStep": 5})
    out = notary.create_authority_state(7)
    assert out.startswith("Error: authority_epoch may be at most 6"), out
    assert "freshness.authorityEpochMaxStep (5)" in out
    assert _epoch(notary.create_authority_state(6)) == 6
    from vouch.exceptions import PolicyError

    for bad in (0, -1, "two", 2**53, True):
        with pytest.raises(PolicyError, match="/freshness/authorityEpochMaxStep: must be"):
            notary._amend_policy(freshness={"authorityEpochMaxStep": bad})


@pytest.mark.parametrize("epoch", [-1, True, 2**53, 10**30])
def test_create_authority_state_refuses_an_epoch_out_of_range(own, monkeypatch, epoch):
    did, _, tmp_path = own
    _rules(monkeypatch, tmp_path, {did: [_STATE_RULE]})
    out = notary.create_authority_state(epoch)
    assert out == f"Error: authority_epoch must be a whole number from 0 to {2**53 - 1}."


def test_create_authority_state_signs_only_a_status_the_rules_allow(own, monkeypatch):
    did, _, tmp_path = own
    only_suspend = {
        "action": "create_authority_state",
        "target": "authority-state",
        "resource": f"{did}/suspended",
    }
    _rules(monkeypatch, tmp_path, {did: [only_suspend]})
    refusal = _refusal(notary.create_authority_state(1))
    assert refusal is not None and refusal["resource"] == f"{did}/active"
    assert json.loads(notary.create_authority_state(1, status="suspended"))["proof"]
    out = notary.create_authority_state(2, status="paused")
    assert out.startswith("Error: status must be one of active, suspended")


@pytest.mark.parametrize(
    "subject", ["did:web:a.example/../did:web:b.example", "did:web:a.example/active", "nobody", ""]
)
def test_create_authority_state_refuses_a_subject_that_is_not_a_did(own, monkeypatch, subject):
    did, _, tmp_path = own
    _rules(monkeypatch, tmp_path, {did: [_STATE_RULE]})
    out = notary.create_authority_state(1, subject_did=subject)
    if subject == "":
        # An empty subject means this server's own DID.
        assert json.loads(out)["credentialSubject"]["id"] == did
    else:
        assert out == "Error: subject_did must be a DID."


# ---------------------------------------------------------------------------
# delegate: the delegatee is a rule, and a grant needs a rule for its subtree
# ---------------------------------------------------------------------------

_READ = {"action": "read", "target": "calendar", "resource": "calendar/**"}


def test_delegate_hands_a_grant_only_to_a_delegatee_the_rules_allow(own, monkeypatch):
    did, _, tmp_path = own
    helper, _ = _identity()
    stranger, _ = _identity()
    _rules(monkeypatch, tmp_path, {did: [_READ], helper.did: [_READ]})
    out = notary.delegate(
        action="read", target="calendar", resource="calendar/work", to=stranger.did
    )
    refusal = _refusal(out)
    assert refusal is not None, out
    assert refusal["delegatee"] == stranger.did and refusal["reason"] == "unknown did"
    assert stranger.did in refusal["fix"]
    grant = json.loads(
        notary.delegate(action="read", target="calendar", resource="calendar/work", to=helper.did)
    )
    assert grant["credentialSubject"]["intent"]["delegatee"] == helper.did


def test_delegate_refuses_a_delegatee_allowed_only_part_of_the_grant(own, monkeypatch):
    did, _, tmp_path = own
    helper, _ = _identity()
    # The helper may read calendar/work and one level under it, not deeper.
    one_level = {"action": "read", "target": "calendar", "resource": "calendar/work/*"}
    exact = dict(one_level, resource="calendar/work")
    _rules(monkeypatch, tmp_path, {did: [_READ], helper.did: [exact, one_level]})
    out = notary.delegate(action="read", target="calendar", resource="calendar/work", to=helper.did)
    refusal = _refusal(out)
    assert refusal is not None, out
    assert refusal["delegatee"] == helper.did
    assert refusal["reason"] == "resource outside scope"
    assert refusal["resource"] == "calendar/work/**"
    # Missing the resource itself is refused too.
    _rules(monkeypatch, tmp_path, {did: [_READ], helper.did: [one_level]})
    out = notary.delegate(action="read", target="calendar", resource="calendar/work", to=helper.did)
    assert _refusal(out)["resource"] == "calendar/work"


@pytest.mark.parametrize("to", ["helper", "did:web:a.example/x", "did:key:z6Mk abc", " "])
def test_delegate_refuses_a_delegatee_that_is_not_a_did(own, monkeypatch, to):
    did, _, tmp_path = own
    _rules(monkeypatch, tmp_path, {did: [_READ]})
    out = notary.delegate(action="read", target="calendar", resource="calendar/work", to=to)
    assert out == "Error issuing delegation: 'to' must be a DID."


def test_delegate_takes_the_line_of_an_agent_and_names_its_keys(own, monkeypatch):
    from vouch import AgentIdentity

    did, _, tmp_path = own
    helper = AgentIdentity.from_keypair(generate_identity(post_quantum=True))
    _rules(monkeypatch, tmp_path, {did: [_READ], helper.did: [_READ]})
    asked = {"action": "read", "target": "calendar", "resource": "calendar/work"}
    intent = json.loads(notary.delegate(**asked, to=helper.agent_line))["credentialSubject"][
        "intent"
    ]
    assert intent["delegatee"] == helper.did
    assert intent["delegateeKeys"]["mldsa"] == helper._signer.public_key_mldsa_multikey()
    # The rules are asked about the DID in the line.
    stranger = AgentIdentity(persist=False)
    assert _refusal(notary.delegate(**asked, to=stranger.agent_line))["delegatee"] == stranger.did
    assert "Error issuing delegation" in notary.delegate(**asked, to=helper.agent_line[:-9])


def test_delegate_needs_a_rule_covering_every_depth_under_the_resource(own, monkeypatch):
    did, _, tmp_path = own
    one_level = {"action": "read", "target": "calendar", "resource": "calendar/work/*"}
    _rules(
        monkeypatch, tmp_path, {did: [{**one_level}, {**one_level, "resource": "calendar/work"}]}
    )
    refusal = _refusal(notary.delegate(action="read", target="calendar", resource="calendar/work"))
    assert refusal is not None
    assert refusal["reason"] == "resource outside scope"
    assert refusal["resource"] == "calendar/work/**"
    for wide in ("calendar/work/**", "calendar/**", "cal*/**", "**"):
        _rules(monkeypatch, tmp_path, {did: [{**one_level, "resource": wide}]})
        out = notary.delegate(action="read", target="calendar", resource="calendar/work")
        assert json.loads(out)["proof"], (wide, out)


# ---------------------------------------------------------------------------
# HTTP transport: a warning when it listens beyond this machine
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.20", "notary.example"])
def test_http_transport_warns_when_not_on_loopback(host, caplog):
    with caplog.at_level(logging.WARNING, logger=notary.__name__):
        assert notary._warn_if_http_exposed(host, 8080) is True
    assert "no authentication of its own" in caplog.text
    assert f"{host}:8080" in caplog.text


@pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.2", "localhost", "::1", "[::1]"])
def test_http_transport_is_quiet_on_loopback(host, caplog):
    with caplog.at_level(logging.WARNING, logger=notary.__name__):
        assert notary._warn_if_http_exposed(host, 8080) is False
    assert caplog.text == ""


def _open_policy(monkeypatch, tmp_path):
    """A policy that lets this server sign anything, and $VOUCH_DIR in tmp_path."""
    path = tmp_path / "open-policy.json"
    path.write_text(json.dumps({"version": 1, "signing": {"allowAnyAction": True}}))
    monkeypatch.setenv("VOUCH_POLICY", str(path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / "vdir"))
    monkeypatch.setattr(notary, "_STATE_DIR", None)
    monkeypatch.setattr(notary, "_POLICY_PATH", None)
    return path


@pytest.mark.parametrize("transport", ["http", "streamable-http", "sse"])
def test_main_warns_before_serving_http_on_a_public_host(monkeypatch, caplog, transport, tmp_path):
    served = []
    monkeypatch.setattr(notary, "_HOST", "0.0.0.0")
    monkeypatch.setenv("VOUCH_MCP_TRANSPORT", transport)
    monkeypatch.setattr("sys.argv", ["vouch-mcp-signer"])
    _open_policy(monkeypatch, tmp_path)
    monkeypatch.setattr(notary.mcp, "run", lambda *a, **k: served.append(k))
    with caplog.at_level(logging.WARNING, logger=notary.__name__):
        notary.main()
    assert served
    assert "no authentication of its own" in caplog.text


def test_main_does_not_warn_for_stdio(monkeypatch, caplog, tmp_path):
    monkeypatch.setattr(notary, "_HOST", "0.0.0.0")
    monkeypatch.setenv("VOUCH_MCP_TRANSPORT", "stdio")
    monkeypatch.setattr("sys.argv", ["vouch-mcp-signer"])
    _open_policy(monkeypatch, tmp_path)
    monkeypatch.setattr(notary.mcp, "run", lambda *a, **k: None)
    with caplog.at_level(logging.WARNING, logger=notary.__name__):
        notary.main()
    assert "no authentication" not in caplog.text


# ---------------------------------------------------------------------------
# check_intent_freshness: the agent's key comes from the issuer too
# ---------------------------------------------------------------------------

_PULSE = dict(last_pulse="2026-08-02T10:00:00Z", now_iso="2026-08-02T10:00:20Z")


def _sealed(agent: Signer, escrow: Signer) -> str:
    """A reasoned action by ``agent``, its seal witnessed by ``escrow`` after
    the 10:00:00 heartbeat and acted on at 10:00:20."""
    from datetime import datetime, timezone

    from vouch.profiles import reasoning

    at = lambda s: datetime(2026, 8, 2, 10, 0, s, tzinfo=timezone.utc)  # noqa: E731
    intent = {"action": "transfer", "target": "treasury", "resource": "tx/1"}
    anchor = reasoning.evidence_anchor("ticket", "urn:t:1", evidence=b"ticket")
    justification = reasoning.build_justification(intent, [anchor], commitment_level=3)
    receipt = reasoning.build_escrow_receipt(
        escrow,
        agent_did=agent.get_did(),
        committed_digest=reasoning.justification_digest(justification),
        deposited_at=at(10),
    )
    cred = reasoning.sign_reasoned_action(
        agent, intent=intent, justification=justification, escrow_receipt=receipt, valid_from=at(20)
    )
    return json.dumps(cred)


def test_intent_freshness_does_not_use_a_caller_key_for_a_did_web_issuer(own, monkeypatch):
    notary._amend_policy(trust={"issuers": "did:web:bank.example"})
    other, _ = _identity()
    escrow_id, escrow = _identity()
    # The escrow must be a party the policy pins.
    notary._amend_policy(trust={"keys": {escrow.did: _multikey(escrow_id)}})
    claimed = Signer(private_key=other.private_key_jwk, did="did:web:bank.example")
    cred = _sealed(claimed, escrow)
    out = notary.check_intent_freshness(
        cred, public_key=_multikey(other), escrow_public_key=_multikey(escrow_id), **_PULSE
    )
    assert out == notary.with_help(
        f"REJECTED: {notary.NO_ISSUER_KEY}\n  note: {notary.KEY_NOT_USED_NOTE}"
    )
    # An issuer this server does not trust: refused, and nothing is fetched.
    stranger = Signer(private_key=other.private_key_jwk, did="did:web:stranger.example")
    out = notary.check_intent_freshness(
        _sealed(stranger, escrow),
        public_key=_multikey(other),
        escrow_public_key=_multikey(escrow_id),
        **_PULSE,
    )
    assert out.startswith("UNTRUSTED ISSUER")


def test_intent_freshness_takes_a_caller_key_only_when_the_did_key_encodes_it(own):
    agent_id, agent = _identity()
    other, other_signer = _identity()
    # A did:key counts only when the policy lists it.
    out = notary.check_intent_freshness(
        _sealed(agent, _identity()[1]), public_key=_multikey(agent_id), **_PULSE
    )
    assert out.startswith("UNTRUSTED ISSUER")
    notary._amend_policy(trust={"issuers": agent.did})
    escrow_id, escrow = _identity()
    # The escrow must be a party the policy pins.
    notary._amend_policy(trust={"keys": {escrow.did: _multikey(escrow_id)}})
    escrow_key = _multikey(escrow_id)
    out = notary.check_intent_freshness(
        _sealed(agent, escrow),
        public_key=_multikey(agent_id),
        escrow_public_key=escrow_key,
        **_PULSE,
    )
    assert out.startswith("FRESH") and "note:" not in out
    out = notary.check_intent_freshness(
        _sealed(agent, escrow), public_key=_multikey(other), escrow_public_key=escrow_key, **_PULSE
    )
    assert out.startswith("FRESH")
    assert _verdict(out).endswith(f"\n  note: {notary.KEY_NOT_USED_NOTE}")


def test_intent_freshness_checks_its_own_did_web_actions_with_its_own_key(own, monkeypatch):
    me, mine = _identity("notary.example")
    _use_identity(monkeypatch, me)
    escrow_id, escrow = _identity()
    # The escrow must be a party the policy pins.
    notary._amend_policy(trust={"keys": {escrow.did: _multikey(escrow_id)}})
    out = notary.check_intent_freshness(
        _sealed(mine, escrow), escrow_public_key=_multikey(escrow_id), **_PULSE
    )
    assert out.startswith("FRESH") and "note:" not in out


# ---------------------------------------------------------------------------
# verify_authority_state and verify_disconnected_edge: the key you give
# ---------------------------------------------------------------------------


def test_verify_authority_state_says_when_the_key_was_not_checked_against_the_issuer(own):
    from vouch.status.authority import sign_authority_state

    other, _ = _identity()
    claimed = Signer(private_key=other.private_key_jwk, did="did:web:treasury.example")
    state = json.dumps(sign_authority_state(claimed, 4))
    out = notary.verify_authority_state(state, _multikey(other))
    assert out.startswith("VERIFIED\n  issuer:  did:web:treasury.example")
    assert out.endswith(f"\n  key:     {notary.KEY_NOT_BOUND_LINE}.")
    # A did:key issuer's own key is checked against the issuer: no such line.
    issuer, signer = _identity()
    out = notary.verify_authority_state(
        json.dumps(sign_authority_state(signer, 4)), _multikey(issuer)
    )
    assert out.startswith("VERIFIED") and notary.KEY_NOT_BOUND_LINE not in out


def _edge(signer: Signer, issuer: str, vm: str) -> str:
    from vouch.crypto import data_integrity

    cred = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential", "FreshnessToken"],
        "issuer": issuer,
        "credentialSubject": {"id": "urn:robot:7", "epoch": 3},
    }
    cred["proof"] = data_integrity.build_proof(cred, signer._raw_priv, vm)
    return json.dumps(cred)


def test_verify_disconnected_edge_says_when_the_key_was_not_checked_against_the_issuer(own):
    other, other_signer = _identity()
    edge = _edge(other_signer, "did:web:edge.example", "did:web:edge.example#key-1")
    # A bare key never vouches for a did:web issuer.
    out = notary.verify_disconnected_edge(edge, _multikey(other))
    assert out.startswith("REJECTED")
    # Named for that DID, it verifies, and the answer says the key was not
    # checked against the issuer's DID document.
    out = notary.verify_disconnected_edge(edge, _multikey(other), issuer_did="did:web:edge.example")
    assert out.startswith("VERIFIED") and "did:web:edge.example" in out
    assert out.endswith(f"\n  key:     {notary.KEY_NOT_BOUND_LINE}.")
    # A did:key issuer signed by some other key that is given: refused.
    issuer, signer = _identity()
    vm = f"{issuer.did}#{issuer.did.split(':')[-1]}"
    out = notary.verify_disconnected_edge(_edge(other_signer, issuer.did, vm), _multikey(other))
    assert out.startswith("REJECTED")
    # The did:key issuer's own key: verified, with no such line.
    out = notary.verify_disconnected_edge(_edge(signer, issuer.did, vm), _multikey(issuer))
    assert out.startswith("VERIFIED") and notary.KEY_NOT_BOUND_LINE not in out


# ---------------------------------------------------------------------------
# $VOUCH_DIR/mcp: the authority epoch record survives a restart
# ---------------------------------------------------------------------------

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")


@pytest.fixture
def state(own, monkeypatch):
    """A state folder (not created yet) and rules that allow publishing."""
    did, _, tmp_path = own
    folder = tmp_path / "vdir" / "mcp"
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / "vdir"))
    monkeypatch.setattr(notary, "_STATE_DIR", str(folder))
    _rules(monkeypatch, tmp_path, {did: [_STATE_RULE]})
    monkeypatch.setenv("VOUCH_POLICY", str(tmp_path / "rules.json"))
    monkeypatch.setattr(notary, "_POLICY_PATH", None)
    return did, folder


def _restart():
    """What a restart forgets: everything the server held in memory."""
    notary._authority_epochs.clear()


def _serve(monkeypatch):
    """Run main() on stdio without serving; returns the list of runs."""
    runs = []
    monkeypatch.setenv("VOUCH_MCP_TRANSPORT", "stdio")
    monkeypatch.setattr("sys.argv", ["vouch-mcp-signer"])
    monkeypatch.setattr(notary.mcp, "run", lambda *a, **k: runs.append(k))
    return runs


def test_authority_epoch_survives_a_restart_with_a_state_folder(state):
    did, folder = state
    assert _epoch(notary.create_authority_state(7)) == 7
    _restart()
    assert notary.create_authority_state(9).startswith("Error: authority_epoch may be at most 8")
    assert notary.create_authority_state(3).startswith(
        "Error: authority_epoch must be greater than 7"
    )
    assert _epoch(notary.create_authority_state(8)) == 8
    # Each (issuer, subject) keeps its own record.
    other, _ = _identity()
    assert _epoch(notary.create_authority_state(2, subject_did=other.did)) == 2
    _restart()
    assert notary.create_authority_state(4, subject_did=other.did).startswith("Error")
    record = json.loads((folder / "authority-epochs.json").read_text())
    assert record == {
        "version": 1,
        "epochs": sorted(
            [
                {"issuer": did, "subject": did, "epoch": 8},
                {"issuer": did, "subject": other.did, "epoch": 2},
            ],
            key=lambda e: (e["issuer"], e["subject"]),
        ),
    }


def test_the_record_of_epochs_is_not_waited_for_without_end(state, monkeypatch):
    from vouch.policy import _edit

    fcntl = pytest.importorskip("fcntl")
    folder = state[1]
    assert _epoch(notary.create_authority_state(1)) == 1
    whole = _edit.LOCK_SECONDS
    monkeypatch.setattr(_edit, "LOCK_SECONDS", 0.2)
    busy = (
        f"Error: another program keeps the folder {folder} locked. Nothing was changed. "
        "Try again when it is done; nothing was published."
    )
    with (folder / "authority-epochs.lock").open("rb") as other:
        fcntl.flock(other, fcntl.LOCK_EX)
        assert notary.create_authority_state(2) == busy
    with notary._authority_epochs_lock:
        assert notary.create_authority_state(2) == busy
    monkeypatch.setattr(_edit, "LOCK_SECONDS", whole)
    assert _epoch(notary.create_authority_state(2)) == 2


@posix_only
def test_state_folder_and_record_are_owner_only(state):
    _, folder = state
    assert _epoch(notary.create_authority_state(1)) == 1
    assert folder.stat().st_mode & 0o777 == 0o700
    assert (folder / "authority-epochs.json").stat().st_mode & 0o777 == 0o600
    assert not [p.name for p in folder.iterdir() if p.name.endswith(".tmp")]


@posix_only
@pytest.mark.parametrize("mode", [0o770, 0o707, 0o777])
def test_server_will_not_start_with_a_state_folder_others_can_write(state, monkeypatch, mode):
    _, folder = state
    folder.mkdir(parents=True)
    folder.chmod(mode)
    runs = _serve(monkeypatch)
    with pytest.raises(SystemExit) as stopped:
        notary.main()
    assert "can be changed by other users" in str(stopped.value)
    assert runs == []
    # The tool refuses too, and nothing is signed.
    out = notary.create_authority_state(1)
    assert out.startswith("Error: the MCP state folder") and out.endswith("nothing was published.")


@posix_only
def test_a_record_others_can_change_or_that_is_a_link_stops_publishing(state, monkeypatch):
    _, folder = state
    assert _epoch(notary.create_authority_state(5)) == 5
    record = folder / "authority-epochs.json"
    record.chmod(0o620)
    out = notary.create_authority_state(6)
    assert "can be changed by other users" in out and out.endswith("nothing was published.")
    record.chmod(0o600)
    elsewhere = folder.parent / "elsewhere.json"
    record.rename(elsewhere)
    record.symlink_to(elsewhere)
    out = notary.create_authority_state(6)
    assert "cannot be opened" in out and out.endswith("nothing was published.")
    with pytest.raises(SystemExit):
        _serve(monkeypatch)
        notary.main()


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        "{}",
        '{"version": 1, "epochs": [{"issuer": "did:key:z", "subject": "did:key:z", "epoch": true}]}',
        '{"version": 1, "epochs": [{"issuer": "did:key:z", "subject": "did:key:z", "epoch": -1}]}',
        '{"version": 2, "epochs": []}',
        '{"version": 1, "epochs": [], "extra": 1}',
    ],
    ids=["not-json", "empty-object", "bool-epoch", "negative-epoch", "version", "extra-key"],
)
def test_a_damaged_record_stops_publishing_and_starting(state, monkeypatch, text):
    _, folder = state
    folder.parent.mkdir()
    folder.mkdir(mode=0o700)
    record = folder / "authority-epochs.json"
    record.write_text(text)
    record.chmod(0o600)
    out = notary.create_authority_state(1)
    assert out.endswith("is not a record this server wrote; nothing was published."), out
    runs = _serve(monkeypatch)
    with pytest.raises(SystemExit):
        notary.main()
    assert runs == []


def test_a_record_that_cannot_be_saved_publishes_nothing(state, monkeypatch):
    _, folder = state
    assert _epoch(notary.create_authority_state(1)) == 1

    def fail(*args, **kwargs):
        raise OSError("disk full")

    with monkeypatch.context() as patched:
        patched.setattr(os, "replace", fail)
        out = notary.create_authority_state(2)
    assert out == (
        "Error: the authority epoch could not be saved in the MCP state folder ($VOUCH_DIR/mcp) "
        "(OSError); "
        "nothing was published."
    )
    assert not [p.name for p in folder.iterdir() if p.name.endswith(".tmp")]
    record = json.loads((folder / "authority-epochs.json").read_text())
    assert [e["epoch"] for e in record["epochs"]] == [1]


def test_main_keeps_epochs_in_the_vouch_dir(monkeypatch, tmp_path):
    runs = _serve(monkeypatch)
    _open_policy(monkeypatch, tmp_path)
    notary.main()
    assert runs
    assert notary._STATE_DIR == str(tmp_path / "vdir" / "mcp")
    assert (tmp_path / "vdir" / "mcp").is_dir()
    assert (tmp_path / "vdir" / "mcp").stat().st_mode & 0o777 == 0o700


def test_main_starts_quietly_with_a_usable_state_folder(state, monkeypatch, caplog):
    _, folder = state
    runs = _serve(monkeypatch)
    with caplog.at_level(logging.INFO, logger=notary.__name__):
        notary.main()
    assert runs and folder.is_dir()
    assert "resets on restart" not in caplog.text


@pytest.mark.parametrize(
    "alias",
    ["did:web:EXAMPLE.com", "did:web:Example.Com", "did:web:example.com%3A443"],
)
def test_create_authority_state_writes_a_did_web_subject_one_way(own, monkeypatch, alias):
    did, _, tmp_path = own
    _rules(monkeypatch, tmp_path, {did: [_STATE_RULE]})
    first = notary.create_authority_state(5, subject_did="did:web:example.com")
    assert _epoch(first) == 5
    # Another spelling of the same subject continues its record.
    out = notary.create_authority_state(2**53 - 1, subject_did=alias)
    assert out.startswith("Error: authority_epoch may be at most 6"), out
    out = notary.create_authority_state(6, subject_did=alias)
    assert json.loads(out)["credentialSubject"]["id"] == "did:web:example.com"


def test_create_authority_state_keeps_a_port_other_than_443(own, monkeypatch):
    did, _, tmp_path = own
    _rules(monkeypatch, tmp_path, {did: [_STATE_RULE]})
    out = notary.create_authority_state(4, subject_did="did:web:Example.com%3A8443:team")
    assert json.loads(out)["credentialSubject"]["id"] == "did:web:example.com%3A8443:team"


def test_create_authority_state_checks_the_rules_on_the_one_spelling(own, monkeypatch):
    did, _, tmp_path = own
    rule = dict(_STATE_RULE, resource="did:web:example.com/*")
    _rules(monkeypatch, tmp_path, {did: [rule]})
    out = notary.create_authority_state(1, subject_did="did:web:EXAMPLE.com%3A443")
    assert json.loads(out)["credentialSubject"]["id"] == "did:web:example.com"


@pytest.mark.parametrize(
    "subject",
    ["did:web:example.com:users%41", "did:web:exa_mple.com", "did:web:example.com%3A0"],
)
def test_create_authority_state_refuses_a_subject_it_cannot_write_one_way(
    own, monkeypatch, subject
):
    did, _, tmp_path = own
    _rules(monkeypatch, tmp_path, {did: [_STATE_RULE]})
    out = notary.create_authority_state(1, subject_did=subject)
    assert out.startswith("Error: subject_did"), out


def test_sign_tool_describes_the_post_quantum_proof_set():
    """The model reads the sign tool's description: post_quantum is a proof
    set of two suites, never the composite profile."""
    text = notary.sign.__doc__ or ""
    if not text:
        import inspect

        text = inspect.getdoc(notary.sign) or ""
    text = " ".join(text.split())
    assert "proof set" in text
    assert "eddsa-jcs-2022" in text and "mldsa44-jcs-2024" in text
    assert "hybrid-eddsa-mldsa44-jcs-2026" not in text and "composite" not in text.lower()
