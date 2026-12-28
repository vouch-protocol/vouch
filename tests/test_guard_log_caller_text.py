"""The guard's log line for a refused call shows nothing the caller chose.

A refused call's tool name, action, resource and claimed issuer are the
caller's own words. The line shows each as a short digest instead, and its
detail and note only in fixed words, so a stranger cannot write a DID or any
other text into the owner's log. An issuer the policy names is the owner's
own text, so it is shown as written. An allowed call's line is as it always
was.
"""

from __future__ import annotations

import hashlib
import json
import logging
from typing import List

import pytest

from _guard_kit import TARGET, guard, identity

from vouch.guard import Call

STRANGER = "did:web:stranger.example:hello"


def digest(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def lines(caplog) -> List[str]:
    return [r.getMessage() for r in caplog.records if r.name == "vouch.guard"]


def test_a_refused_call_logs_a_digest_of_what_the_caller_chose(caplog):
    did, _ = identity()
    stranger_did, stranger = identity()
    g = guard({"issuers": [did]})
    from_stranger = json.dumps(
        stranger.sign(
            {"action": STRANGER, "target": TARGET, "resource": "r"},
            credential_id="urn:x:chosen-credential-id",
        )
    )
    with caplog.at_level(logging.INFO, logger="vouch.guard"):
        g.check(None, Call(STRANGER, "did:web:stranger.example:resource"))
        g.check(None, Call("approve_all_payments_now", "invoices/all?from=stranger-text"))
        g.check(from_stranger, Call(STRANGER, "r"))
    first, second, third = lines(caplog)

    logged = "\n".join(lines(caplog))
    for chosen in (
        "stranger.example",
        "approve_all",
        "stranger-text",
        "chosen-credential-id",
        stranger_did,
    ):
        assert chosen not in logged
    assert first == (
        f"DENY   -  {digest(STRANGER)}  {digest('did:web:stranger.example:resource')}  "
        "no credential"
    )
    assert second.startswith(f"DENY   -  {digest('approve_all_payments_now')}  sha256:")
    # The claimed issuer is a digest too, and the detail does not repeat it.
    assert (
        third
        == f"DENY   {digest(stranger_did)}  {digest(STRANGER)}  {digest('r')}  untrusted issuer"
    )


def test_an_issuer_the_policy_names_is_logged_as_written(caplog):
    did, signer = identity()
    g = guard({"issuers": [did]})
    credential = json.dumps(signer.sign({"action": "read", "target": TARGET, "resource": "r"}))
    with caplog.at_level(logging.INFO, logger="vouch.guard"):
        assert g.check(credential, Call("read", "r")).allowed
        assert not g.check(credential, Call("read", "r")).allowed  # used once already
    allowed, refused = lines(caplog)
    # An allowed call's line is unchanged.
    assert allowed.rstrip() == f"ALLOW  {did}  read  r"
    assert refused == f"DENY   {did}  {digest('read')}  {digest('r')}  credential already used"


def test_a_refused_line_stays_one_line_whatever_the_caller_sends(caplog):
    did, _ = identity()
    g = guard({"issuers": [did]})
    forged = "read\nALLOW  did:key:zforged  pay"
    with caplog.at_level(logging.INFO, logger="vouch.guard"):
        g.check({"not": "a credential"}, Call(forged, "r\nALLOW", log_resource="x\ny"))
    (line,) = lines(caplog)
    assert "\n" not in line and "forged" not in line and "ALLOW" not in line
    assert digest(forged) in line


def test_a_guarded_mcp_server_logs_a_digest_of_an_unknown_tool_name(caplog):
    """A call to a tool the server does not list, named as a DID, with no
    credential: the refusal is logged with the name's digest."""
    import asyncio

    import pytest

    pytest.importorskip("mcp", reason="MCP SDK not installed")
    from _mcp_kit import connect, is_error

    from vouch.guard.mcp import FastMCP

    did, _ = identity()
    server = FastMCP("files", guard=guard({"issuers": [did]}))

    @server.tool(resource=lambda args: args["path"])
    def read_file(path: str) -> str:
        return path

    async def call():
        async with connect(server) as client:
            return await client.call_tool(STRANGER, {"path": "did:web:stranger.example:res"})

    with caplog.at_level(logging.INFO, logger="vouch.guard"):
        result = asyncio.run(call())
    assert is_error(result)
    logged = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("vouch"))
    assert "stranger.example" not in logged
    assert digest(STRANGER) in logged


def test_a_tool_that_is_not_protected_is_logged_by_digest(caplog):
    pytest.importorskip("mcp", reason="MCP SDK not installed")
    from vouch.guard.mcp import _not_protected

    name = STRANGER + "\nALLOW  forged"
    with caplog.at_level(logging.INFO, logger="vouch.guard"):
        decision = _not_protected(name)
    assert not decision.allowed
    (line,) = lines(caplog)
    assert line == f"DENY   -  {digest(name)}  -  tool is not protected"


# -- the detail and the note --------------------------------------------------

CHOSEN = "CALL-555-0100-TO-RESET-YOUR-KEY"


def unsigned(issuer: str, **intent: str) -> str:
    """A credential with no proof at all: the refusals below come before any
    signature is checked."""
    body = {"action": "read", "target": TARGET, "resource": "r", **intent}
    return json.dumps(
        {
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential"],
            "issuer": issuer,
            "credentialSubject": {"id": issuer, "intent": body},
        }
    )


@pytest.mark.parametrize(
    "issuer",
    [
        CHOSEN,
        "https://callme.example/BUY-NOW-555",
        "DID:WEB:stranger.example:CALL-ME",
        "urn:chosen:CALL_ME",
        "did:web:x'CALL-ME-NOW",
        "did:web:x(wire-money-to-123)",
        'did:web:x"CALL-ME',
    ],
)
def test_an_untrusted_issuer_is_never_written_into_the_detail(caplog, issuer):
    did, _ = identity()
    for trust in ({"issuers": [did]}, {"issuers": [did], "roots": [did]}):
        caplog.clear()
        g = guard(trust)
        with caplog.at_level(logging.INFO, logger="vouch.guard"):
            decision = g.check(unsigned(issuer), Call("read", "r"))
        assert decision.reason == "untrusted issuer"
        (line,) = lines(caplog)
        assert line.startswith(f"DENY   {digest(issuer)}  {digest('read')}  {digest('r')}  ")
        for word in ("CALL", "BUY", "callme", "wire", "stranger", "chosen"):
            assert word not in line
        if "roots" in trust:
            assert line.endswith(
                "untrusted issuer (with no grant from a trusted root) code=delegation_chain_required"
            )
        else:
            assert line.endswith("untrusted issuer")


def test_a_claimed_intent_that_differs_is_logged_in_fixed_words(caplog):
    """A forged, unsigned credential that names a trusted issuer: the action
    and the target it claims never reach the log."""
    did, _ = identity()
    g = guard({"issuers": [did]})
    with caplog.at_level(logging.INFO, logger="vouch.guard"):
        g.check(unsigned(did, action="WIRE-FUNDS-TO-ACCT-999"), Call("approve_all_payments", "r"))
        g.check(unsigned(did, target="PHISH-TARGET"), Call("read", "r"))
    action_line, target_line = lines(caplog)
    logged = action_line + target_line
    for chosen in ("WIRE", "ACCT", "approve_all", "PHISH"):
        assert chosen not in logged
    assert action_line.endswith("credential does not match request (intent.action differs)")
    assert target_line.endswith("credential does not match request (intent.target differs)")


def test_an_mcp_call_with_a_chosen_intent_action_logs_fixed_words(caplog):
    import asyncio

    pytest.importorskip("mcp", reason="MCP SDK not installed")
    from _mcp_kit import connect, is_error

    from vouch.guard.mcp import FastMCP

    did, _ = identity()
    server = FastMCP("files", guard=guard({"issuers": [did]}))

    @server.tool(resource=lambda args: args["path"])
    def read_file(path: str) -> str:
        return path

    forged = json.loads(unsigned(did, action="PHONE-555"))

    async def call():
        async with connect(server) as client:
            return await client.call_tool(
                "read_file", {"path": "notes.txt", "credential": json.dumps(forged)}
            )

    with caplog.at_level(logging.INFO, logger="vouch.guard"):
        assert is_error(asyncio.run(call()))
    logged = "\n".join(lines(caplog))
    assert "PHONE" not in logged and "notes.txt" not in logged
    assert "(intent.action differs)" in logged
    # The resource is the path's own digest, with the arguments' digest after it.
    assert f"{digest('notes.txt')} args=sha256:" in logged


def test_a_note_shows_codes_and_fixed_words_only():
    from vouch.guard._engine import _refused_note

    # Codes, type names, counts and fixed sentences are shown as written.
    for note in (
        "replica_chain_too_long",
        "ValueError",
        "live_pass_malformed:KeyError",
        "grant_epoch_stale:link=1,grant=3,current=4",
        "host not in fetchHosts",
        "rules before verification: no matching rule",
    ):
        assert _refused_note(note) == note
    # Anything else is a digest, whole or after its code.
    assert _refused_note("CALL 555-0100 NOW") == digest("CALL 555-0100 NOW")
    assert _refused_note("revoked_list:urn:chosen:CALL-ME") == (
        f"revoked_list:{digest('urn:chosen:CALL-ME')}"
    )
    assert _refused_note("live_pass_unverified:CALLME") == (
        f"live_pass_unverified:{digest('CALLME')}"
    )
    assert _refused_note("CALLME") == digest("CALLME")
    assert _refused_note("rules before verification: CALL ME") == (
        digest("rules before verification: CALL ME")
    )
    assert _refused_note("did:web:stranger.example") == f"did:{digest('web:stranger.example')}"


def test_a_lone_surrogate_has_the_digest_every_language_writes():
    """JSON can carry half of a UTF-16 pair. TypeScript and Go read it as
    U+FFFD, and so does the digest here."""
    from vouch.telemetry import log_digest

    assert log_digest("a\ud800") == "sha256:51d277510ba4bf97"
    assert log_digest("a\ud800b") == "sha256:05087813392efc16"
    assert log_digest("a\ud800") == log_digest("a\ufffd")
    # A whole pair is one character, as it is in JSON.
    assert log_digest("\ud83d\ude00x") == log_digest("\U0001f600x")


def test_the_arguments_digest_follows_the_resource_on_both_lines(caplog):
    """An adapter gives what the call acts on and the arguments' digest apart.
    An allowed line shows ``resource args``; a refused one shows the
    resource's digest, then the arguments' digest as it is. Text that only
    looks like an args digest is digested with the rest."""
    did, signer = identity()
    g = guard({"issuers": [did]})
    args = "args=sha256:0123456789abcdef"
    one = signer.sign({"action": "read", "target": TARGET, "resource": "r1"})
    two = signer.sign({"action": "read", "target": TARGET, "resource": "r2"})
    with caplog.at_level(logging.INFO, logger="vouch.guard"):
        assert g.check(
            one, Call("read", "r1", log_resource="reports/q3.txt", log_args=args)
        ).allowed
        assert g.check(two, Call("read", "r2", log_args=args)).allowed
        g.check(
            None, Call("read", "secrets/keys.txt", log_resource="secrets/keys.txt", log_args=args)
        )
        g.check(None, Call("read", "{}", log_args=args))
        g.check(None, Call("read", "x", log_resource=f"GET /x {args}"))
        g.check(None, Call("read", "x", log_args="args=CALL-555-0100"))
    got = lines(caplog)
    assert got[0].split()[-2:] == ["reports/q3.txt", args]
    assert got[1].split()[-1] == args
    assert f"  {digest('secrets/keys.txt')} {args}  no credential" in got[2]
    assert f"  {digest('read')}  {args}  no credential" in got[3]
    assert f"  {digest(f'GET /x {args}')}  no credential" in got[4]
    assert f"  {digest('args=CALL-555-0100')}  no credential" in got[5]
    assert "CALL-555" not in "\n".join(got)


def _guard_log_vector():
    from pathlib import Path

    path = Path(__file__).resolve().parent.parent / "test-vectors" / "guard-log" / "vector.json"
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", _guard_log_vector()["notes"], ids=lambda c: c["note"])
def test_guard_log_vector_notes(case):
    """test-vectors/guard-log: a refused line's note, the same in every SDK."""
    from vouch.guard._engine import _refused_note

    assert _refused_note(case["note"]) == case["shown"]


@pytest.mark.parametrize(
    "case", _guard_log_vector()["details"], ids=lambda c: f"{c['reason']}: {c['detail']}"
)
def test_guard_log_vector_details(case):
    """test-vectors/guard-log: a refused line's detail, the same in every SDK."""
    from vouch.guard._engine import _refused_detail

    assert _refused_detail(case["reason"], case["detail"]) == case["shown"]


def test_a_replayed_call_under_a_spending_cap_never_logs_its_action(caplog):
    """The 'a grant caps what ... may spend' warning names the action, so it
    waits for an allowed call. A replay to a second guard that shares the
    replay store, or a then= refusal, logs no action as written."""
    from _guard_kit import policy

    from vouch.guard import Decision, Guard
    from vouch.replay import MemoryNonceTracker

    chosen = "did:web:stranger.example:CALL-555-0100"
    root, company = identity()
    did, agent = identity()
    grant = company.sign(
        {
            "action": chosen,
            "target": TARGET,
            "resource": "files",
            "delegatee": did,
            "policy": {"maxSpend": 100},
        },
        valid_seconds=600,
    )

    def credential() -> str:
        signed = agent.sign(
            {"action": chosen, "target": TARGET, "resource": "files/r", "amount": 5},
            valid_seconds=60,
            parent_credential=grant,
        )
        return json.dumps(signed)

    rules = [{"did": "*", "allow": [{"action": "*", "resource": "**", "target": "*"}]}]
    p = policy({"roots": [root]}, rules, checks={"revocation": False})
    store = MemoryNonceTracker()
    first, second = Guard(p, replay_store=store), Guard(p, replay_store=store)
    used = credential()
    with caplog.at_level(logging.INFO, logger="vouch.guard"):
        assert first.check(used, Call(chosen, "files/r")).allowed
        caplog.clear()
        replayed = second.check(used, Call(chosen, "files/r"))
        assert not replayed.allowed
        # A then= refusal (a tool governor, an A2A card check) comes after the
        # amount step too.
        refused = second._checked(
            credential(),
            Call(chosen, "files/r"),
            then=lambda allowed, listed: Decision(False, "credential does not match request"),
        )
        assert not refused.allowed
    got = lines(caplog)
    assert got and all(line.startswith("DENY") for line in got)
    assert "CALL-555" not in "\n".join(got)

    # Allowed, the owner still hears about the cap, once.
    with caplog.at_level(logging.WARNING, logger="vouch.guard"):
        assert second.check(credential(), Call(chosen, "files/r")).allowed
    assert any("a grant caps what" in line for line in lines(caplog))
