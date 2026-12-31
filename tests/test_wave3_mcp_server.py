"""vouch-mcp server tools and require_signed: adversarial cases for the Wave 3
MCP findings. Each test names the finding it covers and fails on the old code."""

from __future__ import annotations

import asyncio
import json

import pytest

pytest.importorskip("mcp", reason="MCP SDK not installed")

from _mcp_kit import connect, is_error  # noqa: E402

from vouch import Signer
from vouch.crypto import jcs
from vouch.autosign import reset_default_signer  # noqa: E402
from vouch.servers import mcp_signer as notary
from vouch.keys import generate_identity  # noqa: E402
from vouch.guard import Call, Guard  # noqa: E402
from vouch.replay import MemoryReplayStore  # noqa: E402
from vouch.policy import Policy  # noqa: E402


def _identity():
    ident = generate_identity()
    return ident, Signer(private_key=ident.private_key_jwk, did=ident.did)


@pytest.fixture
def own(monkeypatch, tmp_path):
    """This server's identity, with no rules file and no trusted issuers."""
    ident, signer = _identity()
    monkeypatch.setenv("VOUCH_KEY", ident.private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", ident.did)
    monkeypatch.setattr(notary, "_AAT_CHAIN", None)
    monkeypatch.setattr(notary, "_AAT_ROOT_KEY", None)
    notary._use_policy(None)
    reset_default_signer()
    yield ident.did, signer, tmp_path
    reset_default_signer()
    notary._policy_cache.clear()


def _rules(monkeypatch, tmp_path, did, allow, *others):
    """Rules giving ``did`` (and each DID in ``others``) the same ``allow``."""
    blocks = [{"did": d, "allow": allow} for d in (did,) + others]
    path = tmp_path / "server-rules.json"
    # The delegate tool issues grants only with signing.allowGrants on.
    policy = {"version": 1, "signing": {"allowGrants": True}, "rules": blocks}
    path.write_text(json.dumps(policy))
    notary._use_policy(str(path))


def _refused(out):
    try:
        return json.loads(out).get("error") == "refused"
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# H3: every tool that signs applies the rules and a lifetime cap
# ---------------------------------------------------------------------------


def test_h3_delegate_signs_nothing_without_rules(own):
    stranger, _ = _identity()
    out = notary.delegate(
        action="transfer", target="bank", resource="acct/ops", to=stranger.did, valid_seconds=60
    )
    assert _refused(out), out


def test_h3_delegate_hands_on_only_what_the_rules_give_for_everything_under_it(own, monkeypatch):
    did, _, tmp_path = own
    helper, _ = _identity()
    # The rules allow exactly calendar/work, but a grant for calendar/work also
    # covers calendar/work/anything: refused.
    exact = [{"action": "read", "target": "calendar", "resource": "calendar/work"}]
    _rules(monkeypatch, tmp_path, did, exact, helper.did)
    out = notary.delegate(action="read", target="calendar", resource="calendar/work", to=helper.did)
    assert _refused(out) and json.loads(out)["resource"] == "calendar/work/**"
    wide = [{"action": "read", "target": "calendar", "resource": "calendar/**"}]
    _rules(monkeypatch, tmp_path, did, wide, helper.did)
    grant = json.loads(
        notary.delegate(action="read", target="calendar", resource="calendar/work", to=helper.did)
    )
    assert grant["credentialSubject"]["intent"]["delegatee"] == helper.did
    out = notary.delegate(
        action="read",
        target="calendar",
        resource="calendar/work",
        to=helper.did,
        valid_seconds=10**8,
    )
    assert out.startswith("Error: valid_seconds may be at most 3600")


def test_h3_the_other_signing_tools_need_rules(own, monkeypatch):
    did, _, tmp_path = own
    assert _refused(notary.disclose_ai_origin("sha256:ab", content_ref="doc://x"))
    assert _refused(notary.create_session("calendar", valid_seconds=60))
    assert _refused(notary.create_authority_state(1))
    allow = [
        {"action": "disclose", "target": "doc://x", "resource": "**"},
        {"action": "create_session", "target": "session", "resource": "**"},
        {"action": "create_authority_state", "target": "authority-state", "resource": "**"},
    ]
    _rules(monkeypatch, tmp_path, did, allow)
    assert json.loads(notary.disclose_ai_origin("sha256:ab", content_ref="doc://x"))["proof"]
    assert json.loads(notary.create_session("calendar", valid_seconds=60))["proof"]
    assert json.loads(notary.create_authority_state(1))["proof"]
    # And none of them signs for longer than the limit.
    assert notary.create_session("calendar", valid_seconds=10**7).startswith("Error")
    assert notary.create_authority_state(2, valid_seconds=10**7).startswith("Error")


def test_h3_a_grant_from_delegate_does_not_authorise_a_protected_call(own, monkeypatch):
    """The reviewer's chain: delegate a grant whose intent is the call, then
    present it to a protected server as the call's credential."""
    did, _, tmp_path = own
    attacker, _ = _identity()
    args = {"account": "ops", "amount": 1000000}
    resource = jcs.canonicalize_str(args)
    allow = [{"action": "transfer", "target": "bank", "resource": "**"}]
    _rules(monkeypatch, tmp_path, did, allow, attacker.did)
    grant = notary.delegate(action="transfer", target="bank", resource=resource, to=attacker.did)
    assert json.loads(grant)["credentialSubject"]["intent"]["delegatee"] == attacker.did
    allow = [{"action": "transfer", "target": "bank", "resource": "**"}]
    guard = Guard(
        Policy.from_dict(
            {
                "version": 1,
                "target": "bank",
                "trust": {"issuers": [did]},
                "rules": [{"did": did, "allow": allow}],
            },
            env={},
        ),
        replay_store=MemoryReplayStore(),
    )
    refusal = guard.check(grant, Call("transfer", resource))
    assert refusal.reason == "credential does not match request"
    assert refusal.detail == "a delegation grant is not a call credential"


# ---------------------------------------------------------------------------
# M1: the sign tool caps valid_seconds
# ---------------------------------------------------------------------------


def test_m1_sign_refuses_a_lifetime_past_the_limit(own, monkeypatch):
    did, _, tmp_path = own
    _rules(monkeypatch, tmp_path, did, [{"action": "pay", "target": "bank", "resource": "**"}])
    out = notary.sign(action="pay", target="bank", resource="invoices/42", valid_seconds=10**9)
    assert out.startswith("Error: valid_seconds may be at most 3600")
    notary._amend_policy(signing={"maxValidity": "2h"})
    cred = json.loads(
        notary.sign(action="pay", target="bank", resource="invoices/42", valid_seconds=7200)
    )
    assert cred["proof"]
    # Past the 12 hour replay window the policy itself does not load.
    from vouch.exceptions import PolicyError

    with pytest.raises(PolicyError, match="/signing/maxValidity: must be between 1s and 12h"):
        notary._amend_policy(signing={"maxValidity": "13h"})


# ---------------------------------------------------------------------------
# L3: the sign tool signs a JCS resource exactly
# ---------------------------------------------------------------------------


def test_l3_sign_takes_a_jcs_resource_over_mcp(own, monkeypatch):
    did, _, tmp_path = own
    _rules(monkeypatch, tmp_path, did, [{"action": "transfer", "target": "bank", "resource": "**"}])
    resource = jcs.canonicalize_str({"account": "ops", "amount": 1000000})

    async def main():
        async with connect(notary.mcp) as client:
            # This server's key is Ed25519 alone: it signs with post_quantum off.
            return await client.call_tool(
                "sign",
                {
                    "action": "transfer",
                    "target": "bank",
                    "resource": resource,
                    "post_quantum": False,
                },
            )

    result = asyncio.run(main())
    assert not is_error(result), result.content[0].text
    cred = json.loads(result.content[0].text)
    assert cred["credentialSubject"]["intent"]["resource"] == resource


# ---------------------------------------------------------------------------
# M7: verify answers UNTRUSTED ISSUER and checks the expected intent
# ---------------------------------------------------------------------------


def test_m7_verify_refuses_a_self_signed_stranger(own, monkeypatch):
    trusted, _ = _identity()
    _, stranger = _identity()
    notary._amend_policy(trust={"issuers": trusted.did})
    forged = stranger.sign(
        {"action": "approve_payment", "target": "finance", "resource": "invoice/7"}
    )
    out = notary.verify(json.dumps(forged))
    assert out.startswith("UNTRUSTED ISSUER")
    # Naming it for this check cannot widen the policy's trust.issuers.
    out = notary.verify(json.dumps(forged), trusted_issuers=stranger.did)
    assert out.startswith("UNTRUSTED ISSUER")


def test_m7_verify_checks_the_expected_intent_without_using_the_credential_up(own, monkeypatch):
    trusted, signer = _identity()
    notary._amend_policy(trust={"issuers": trusted.did})
    cred = json.dumps(signer.sign({"action": "pay", "target": "bank", "resource": "invoices/42"}))
    wrong = notary.verify(cred, expected_action="refund")
    assert wrong.startswith("REJECTED: intent.action")
    wrong = notary.verify(cred, expected_resource="invoices/43")
    assert wrong.startswith("REJECTED: intent.resource")
    right = notary.verify(
        cred, expected_action="pay", expected_target="bank", expected_resource="invoices/42"
    )
    assert right.startswith("VERIFIED"), right


# ---------------------------------------------------------------------------
# AAT: the chain is checked against the operator's root key
# ---------------------------------------------------------------------------


def test_aat_gate_denies_without_an_operator_root_key(own, monkeypatch):
    _, _, tmp_path = own
    chain = tmp_path / "leaf.json"
    chain.write_text("{}")
    monkeypatch.setattr(notary, "_AAT_CHAIN", str(chain))
    monkeypatch.setattr(notary, "_AAT_ROOT_KEY", None, raising=False)
    notary._aat_gate_cache.clear()
    try:
        out = notary.check_action_aat("read_file", '{"path": "reports/q3.txt"}')
    finally:
        notary._aat_gate_cache.clear()
    assert out == notary.with_help(
        "DENY: AAT authority is not available (--aat-root-key is not set)."
    )


# ---------------------------------------------------------------------------
# crosslang L8: the function guard takes a bare Multikey and status options
# ---------------------------------------------------------------------------


def _guarded(policy_doc, **kw):
    from vouch.guard import require

    guard = Guard(Policy.from_dict(policy_doc, env={}), replay_store=MemoryReplayStore(), **kw)

    @require(guard, action="a", resource=lambda args: "r")
    def handler(x):
        return "ran"

    return handler


def test_l8_the_function_guard_takes_a_bare_multikey(own):
    ident, signer = _identity()
    handler = _guarded(
        {
            "version": 1,
            "target": "t",
            "trust": {"keys": {ident.did: signer.get_public_key_multikey()}},
            "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
        }
    )
    cred = signer.sign({"action": "a", "target": "t", "resource": "r"})
    assert handler(1, credential=cred) == "ran"


def test_l8_the_function_guard_checks_status_with_roots(own):
    from vouch.exceptions import Refused
    from vouch.status.list import StatusList, build_status_list_entry

    ident, signer = _identity()
    url = "https://status.example/list/1"
    lst = StatusList(status_list_id=url)
    index = lst.allocate_index()
    lst.revoke(index)
    published = signer.sign_status_list(lst)
    handler = _guarded(
        {
            "version": 1,
            "target": "t",
            "trust": {"issuers": [ident.did], "roots": [ident.did]},
            "checks": {"revocation": True},
            "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
        },
        status_fetch=lambda u: published,
    )
    revoked = signer.sign(
        {"action": "a", "target": "t", "resource": "r"},
        credential_status=build_status_list_entry(
            status_list_credential=url, status_list_index=index
        ),
    )
    with pytest.raises(Refused, match="revoked"):
        handler(1, credential=revoked)


def test_a_guard_needs_to_know_whom_to_trust(own):
    from vouch.exceptions import PolicyError

    with pytest.raises(PolicyError, match="who may call"):
        Guard(
            Policy.from_dict(
                {
                    "version": 1,
                    "target": "t",
                    "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
                },
                env={},
            )
        )
