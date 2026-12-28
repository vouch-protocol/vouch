"""
Generate the vectors for what may go on a trace.

    PYTHONPATH=. python test-vectors/telemetry-span/generate.py [--check]

Every answer comes from ``vouch/telemetry.py`` and the places that call it, with
a tracer that writes down what it is told. OpenTelemetry itself is not needed.
"""

import json
import sys
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, Iterator, List, Optional, Sequence
from unittest import mock

HERE = Path(__file__).resolve().parent


sys.path.insert(0, str(HERE.parent / "guard-late"))

from extras_kit import guard as kit, write  # noqa: E402


# ---------------------------------------------------------------------------
# What Python puts on a span
# ---------------------------------------------------------------------------


class Tracer:
    """Every span it was told of, as plain values."""

    def __init__(self) -> None:
        self.spans: List[Dict[str, Any]] = []

    @contextmanager
    def start_as_current_span(self, name: str, **_options: Any) -> Iterator[Any]:
        span: Dict[str, Any] = {"name": name, "attributes": {}, "events": []}
        self.spans.append(span)
        yield SimpleNamespace(
            set_attribute=span["attributes"].__setitem__,
            add_event=lambda event, attributes: span["events"].append(
                {"name": event, "attributes": dict(attributes)}
            ),
        )


def partners_taken(dids: Any) -> bool:
    """Whether telemetry takes this list of partners to name when refused."""
    from vouch import telemetry

    try:
        telemetry._partner_dids(dids)
    except ValueError:
        return False
    return True


def _guarded(case: Dict[str, Any]) -> None:
    from vouch.guard import Call, Decision, Guard

    given = case["decision"]
    passport = given["passport"] and SimpleNamespace(
        issuer=given["passport"]["issuer"], credential_id=given["passport"]["credentialId"]
    )
    decision = Decision(
        given["allowed"],
        given["reason"],
        given["detail"],
        passport=passport,
        rule_id=given["ruleId"],
        issuer=given["issuer"],
        note=given["note"],
    )
    call = Call(transport=case["transport"], resource="reports/q3", **case["call"])
    guard = Guard.__new__(Guard)
    with mock.patch.object(guard, "_check", lambda *given, **named: decision):
        guard.check(None, call)


def _signed(case: Dict[str, Any]) -> None:
    from vouch.signer import Signer

    signer = SimpleNamespace(
        did=case["did"], _issue_core=lambda *given, **named: case["credential"]
    )
    Signer._issue(signer, case["intent"])


def _verified(case: Dict[str, Any]) -> None:
    import vouch
    from vouch.timefmt import parse_protocol_time

    outcome = vouch.verify(
        case["credential"],
        trusted_root=case["trustedRoots"],
        now=parse_protocol_time(case["now"]),
        replay_store=False,
        allow_did_resolution=False,
        require_post_quantum=case["requirePostQuantum"],
    )
    assert (outcome.valid, outcome.reason) == (case["valid"], case["reason"]), outcome.reason


def _live_pass(case: Dict[str, Any]) -> None:
    from vouch.heartbeat.live_pass import verify_live_pass
    from vouch.timefmt import parse_protocol_time

    ok, reason = verify_live_pass(
        case["livePass"], case["vitalsKey"], at_time=parse_protocol_time(case["now"])
    )
    assert (ok, reason) == (case["valid"], case["reason"]), reason


RUN = {
    "guard": _guarded,
    "sign": _signed,
    "delegate": _signed,
    "verify": _verified,
    "live_pass.verify": _live_pass,
}


def span_of(case: Dict[str, Any]) -> Dict[str, Any]:
    """The one span of a case."""
    from vouch import telemetry

    tracer = Tracer()
    partners = telemetry._partner_dids(case.get("recordRefusedIssuers"))
    with (
        mock.patch.object(telemetry, "_tracer", tracer),
        mock.patch.object(telemetry, "_refused_issuers", partners),
    ):
        RUN[case["kind"]](case)
    (span,) = tracer.spans
    return span


def detail_shown(detail: str) -> Optional[str]:
    """How a guard's detail goes on its span, or None when it does not."""
    refused = decision(False, "credential did not verify", detail)
    return span_of(guarded("", refused))["attributes"].get("vouch.refusal.detail")


# ---------------------------------------------------------------------------
# The cases
# ---------------------------------------------------------------------------


def decision(allowed: bool, reason: Any = None, detail: Any = None, **more: Any) -> Dict[str, Any]:
    """A guard's decision, in the shape the core gives it."""
    out = {name: None for name in ("code", "note", "issuer", "ruleId", "tier", "passport")}
    return {"allowed": allowed, "reason": reason, "detail": detail, **out, **more}


def guarded(name: str, given: Dict[str, Any], transport: str = "function", **more: Any) -> Any:
    call = {"action": more.pop("action", "read")}
    if "tier" in more:
        call["tier"] = more.pop("tier")
    return {
        "name": name,
        "kind": "guard",
        "transport": transport,
        "call": call,
        "decision": given,
        **more,
    }


def details() -> List[Dict[str, Any]]:
    from vouch.guard import _engine
    from vouch.guard.a2a import DETAIL_CARD_CHANGED

    free = [
        "intent.action is 'pay', called 'read'",
        "did:web:agent.example",
        "did:web:agent.example, with no grant from a trusted root",
        DETAIL_CARD_CHANGED,
        _engine.DETAIL_TEMPLATE + ": {path} has a '.' or '..' part",
        _engine.DETAIL_TEMPLATE + " ",
        _engine.DETAIL_FAILED + ": more",
        "",
    ]
    fixed = [*kit.fixed_details(), *free]
    return [{"detail": detail, "shown": detail_shown(detail)} for detail in fixed]


def reasons() -> List[Dict[str, Any]]:
    from vouch import telemetry
    from vouch.guard import REASONS

    long = "word " * 32
    given = [
        *REASONS,
        "this credential was already used",
        "live_pass_unverified:no vitals service key supplied",
        "schema_invalid:a message from did:web:agent.example",
        "scope_exceeds_parent:time",
        "Scope:time",
        "not a code: with more after it",
        ":nothing before the colon",
        "code_only:",
        "the chain's starting point is not trusted: run `vouch trust did:web:agent.example`",
        "from did:web:agent.example%3A8443:team, and from did:key:z6Mk",
        "did:web:agent.example",
        "a DID in quotes 'did:web:agent.example'",
        "did: with nothing after it",
        "the credential is malformed (validFrom)",
        "the credential is malformed(validFrom)",
        "  spaces around it  ",
        long.strip()[:160],
        long.strip() + " word",
        "with a\nnew line",
        "with a\ttab",
        "with an accent \u00e9",
        "with \u007f in it",
        "malformed (\n)",
        "(",
        " (all of it)",
        "",
        " ",
        None,
        7,
        True,
        ["revoked"],
    ]
    return [{"reason": reason, "shown": telemetry.fixed_reason(reason)} for reason in given]


def texts() -> List[Dict[str, Any]]:
    from vouch import telemetry

    given: Sequence[Any] = (
        "read",
        "read_customer",
        "GET /reports/q3?page=2",
        " !~",
        "a" * 160,
        "a" * 161,
        "",
        "read\nALLOW",
        "read\n",
        "a\ttab",
        "a\u007fb",
        "caf\u00e9",
        "\u8bfb",
        "a\u200bb",
        None,
        7,
        True,
        {"action": "read"},
        ["read"],
    )
    return [
        {
            "text": text,
            "action": telemetry.showable_action(text),
            "other": telemetry.showable_text(text, "<session>"),
        }
        for text in given
    ]


def suites() -> List[Dict[str, Any]]:
    from vouch import telemetry

    ed, ml, slh = "eddsa-jcs-2022", "mldsa44-jcs-2024", "slhdsa128-jcs-2024"
    given = (
        ("one proof", {"proof": {"cryptosuite": ed}}),
        ("two proofs", {"proof": [{"cryptosuite": ed}, {"cryptosuite": ml}]}),
        ("three proofs", {"proof": [{"cryptosuite": s} for s in (ed, ml, slh)]}),
        ("in the order they are in", {"proof": [{"cryptosuite": ml}, {"cryptosuite": ed}]}),
        ("no proof", {}),
        ("a proof that is null", {"proof": None}),
        ("no proofs in the list", {"proof": []}),
        ("a proof that is a text", {"proof": ed}),
        ("a proof with no suite", {"proof": {"type": "DataIntegrityProof"}}),
        ("a suite that is a number", {"proof": {"cryptosuite": 2022}}),
        ("a suite with a new line", {"proof": {"cryptosuite": f"{ed}\n"}}),
        (
            "one proof of two that can be shown",
            {"proof": [{"cryptosuite": ed}, {"cryptosuite": 1}]},
        ),
        ("one proof of two that is an object", {"proof": [{"cryptosuite": ed}, "x"]}),
        ("a credential that is no object", "x"),
    )
    return [
        {"name": name, "credential": credential, "shown": telemetry.proof_suite(credential)}
        for name, credential in given
    ]


def guards() -> List[Dict[str, Any]]:
    from vouch.guard import _engine

    agent, partner = "did:web:agent.example", "did:web:partner.example"
    seen = {"issuer": agent, "credentialId": "urn:uuid:00000000-0000-4000-8000-000000000001"}

    def yes(**changes: Any) -> Dict[str, Any]:
        given = {"passport": dict(seen, **changes), "ruleId": "read-reports", "issuer": agent}
        return decision(True, tier="routine", **given)

    stranger = decision(False, _engine.REASON_UNTRUSTED_ISSUER, partner, issuer=partner)
    out = [
        guarded(f"allowed, over {way}", yes(), way)
        for way in ("function", "http", "mcp", "openai", "hasura", "a2a")
    ]
    out += [
        guarded("allowed, by a rule with no id", dict(yes(), ruleId=None)),
        guarded("allowed, on a tier the call names", yes(), tier="sensitive"),
        guarded("allowed, on the policy's own tier", yes()),
        guarded("a credential id with a new line", yes(credentialId="urn:x:1\nALLOW")),
        guarded("a credential id of 161 letters", yes(credentialId="u" * 161)),
        guarded("no credential id", yes(credentialId=None)),
        guarded("an action with a new line", yes(), action="read\nALLOW"),
        guarded("an action of 161 letters", yes(), action="r" * 161),
        guarded("no credential", decision(False, _engine.REASON_NO_CREDENTIAL)),
        guarded(
            "a fixed detail",
            decision(False, _engine.REASON_DID_NOT_VERIFY, _engine.DETAIL_FAILED, issuer=agent),
        ),
        guarded(
            "refused after it verified: who signed it is not shown",
            decision(
                False,
                _engine.REASON_ALREADY_USED,
                issuer=agent,
                passport=seen,
                ruleId="read-reports",
            ),
        ),
        guarded(
            "a detail with the caller's words",
            decision(False, _engine.REASON_MISMATCH, "intent.action is 'pay', called 'read'"),
        ),
        guarded(
            "a detail about a template keeps its start",
            decision(
                False, _engine.REASON_MISMATCH, f"{_engine.DETAIL_TEMPLATE}: {{path}} is a list"
            ),
        ),
        guarded(
            "a note is never shown",
            decision(
                False, _engine.REASON_NO_SESSION, note="live_pass_expired by did:web:a.example"
            ),
        ),
        guarded("refused, on a tier the call names", stranger, tier="critical"),
        guarded("a stranger is not named", stranger),
    ]
    for name, partners in (
        ("a partner is named", [partner]),
        ("one of two partners is named", ["did:web:other.example", partner]),
        ("another partner is not this one", ["did:web:other.example"]),
        ("the start of a DID is not the DID", ["did:web:partner"]),
        ("capital letters make another DID", ["did:web:Partner.example"]),
        ("no partners", []),
    ):
        out.append(guarded(name, stranger, recordRefusedIssuers=partners))
    out.append(
        guarded("an allowed partner is only the issuer", yes(), recordRefusedIssuers=[agent])
    )
    return out


def signings() -> List[Dict[str, Any]]:
    agent, helper = "did:web:agent.example", "did:web:helper.example"
    wants = {"action": "read", "target": "files", "resource": "reports/q3?token=a-secret"}
    one = {"id": "urn:uuid:1", "proof": {"cryptosuite": "eddsa-jcs-2022", "proofValue": "z1"}}
    two = dict(one, proof=[one["proof"], {"cryptosuite": "mldsa44-jcs-2024", "proofValue": "u2"}])
    out = []
    for name, intent, credential in (
        ("signed", wants, one),
        ("signed with two proofs", wants, two),
        ("signed, with an id that cannot be shown", wants, dict(one, id="urn:x:1\nALLOW")),
        ("signed for an action that cannot be shown", dict(wants, action="read\nALLOW"), one),
        ("signed with an amount", dict(wants, amount=5), one),
        ("a grant", dict(wants, delegatee=helper), one),
        ("a grant to a DID that cannot be shown", dict(wants, delegatee="did:web:a\nb"), one),
    ):
        kind = "delegate" if "delegatee" in intent else "sign"
        case = {
            "name": name,
            "kind": kind,
            "did": agent,
            "intent": intent,
            "credential": credential,
        }
        out.append(case)
    return out


def checks() -> List[Dict[str, Any]]:
    """Credentials and live passes that are really checked."""
    agent, boss, other = kit.Party(2), kit.Party(1), kit.Party(3)
    wants = {"action": "read", "target": "files", "resource": "reports/q3?token=a-secret"}
    good = kit.credential(agent, wants)
    grant = kit.credential(boss, dict(wants, resource="reports", delegatee=agent.did), seconds=3600)
    under = dict(wants, resource="reports/q3")
    delegated = kit.credential(agent, under, subject=kit.under([grant], under))
    changed = json.loads(json.dumps(good))
    changed["credentialSubject"]["intent"]["action"] = "delete"
    out = []
    for name, credential, roots, valid, reason in (
        ("verified", good, [agent.did], True, None),
        ("verified, under a grant", delegated, [boss.did], True, None),
        (
            "an id that cannot be shown",
            kit.credential(agent, wants, id="urn:x:\n"),
            [agent.did],
            True,
            None,
        ),
        (
            "an action that cannot be shown",
            kit.credential(agent, dict(wants, action="read\nx")),
            [agent.did],
            True,
            None,
        ),
        ("changed after it was signed", changed, [agent.did], False, ...),
        ("it has ended", kit.credential(agent, wants, start=-900), [agent.did], False, ...),
        ("from a root that is not trusted", delegated, [other.did], False, ...),
        ("not an object", [], [agent.did], False, ...),
    ):
        case = {
            "name": name,
            "kind": "verify",
            "credential": kit.compact(credential),
            "trustedRoots": roots,
            # The spans are about the check, made with the Ed25519 proof alone.
            "requirePostQuantum": False,
            "now": kit.NOW,
            "valid": valid,
            "reason": reason,
        }
        out.append(case)
    vitals = kit.Party(20)
    session = {"sessionId": "urn:uuid:00000000-0000-4000-9000-000000000001"}
    for name, live_pass, key, valid in (
        ("a session", kit.live_pass(vitals, agent.did, **session), vitals, True),
        ("a session with no id", kit.live_pass(vitals, agent.did), vitals, True),
        (
            "a session id with a new line",
            kit.live_pass(vitals, agent.did, sessionId="s\nx"),
            vitals,
            True,
        ),
        (
            "a session that has ended",
            kit.live_pass(vitals, agent.did, start=-9000, **session),
            vitals,
            False,
        ),
        (
            "a session from another vitals service",
            kit.live_pass(vitals, agent.did, **session),
            other,
            False,
        ),
    ):
        case = {
            "name": name,
            "kind": "live_pass.verify",
            "livePass": live_pass,
            "vitalsKey": key.multikey,
            "now": kit.NOW,
            "valid": valid,
            "reason": ...,
        }
        out.append(case)
    return [dict(case, reason=reason_of(case)) for case in out]


def reason_of(case: Dict[str, Any]) -> Optional[str]:
    """The reason Python gives, when a case does not say one."""
    import vouch
    from vouch.heartbeat.live_pass import verify_live_pass
    from vouch.timefmt import parse_protocol_time

    if case["reason"] is not ...:
        return case["reason"]
    now = parse_protocol_time(case["now"])
    if case["kind"] == "live_pass.verify":
        return verify_live_pass(case["livePass"], case["vitalsKey"], at_time=now)[1]
    return vouch.verify(
        case["credential"],
        trusted_root=case["trustedRoots"],
        now=now,
        replay_store=False,
        allow_did_resolution=False,
        require_post_quantum=case["requirePostQuantum"],
    ).reason


def build() -> Dict[str, Any]:
    kit.COUNT["ids"] = 0
    spans = [*guards(), *signings(), *checks()]
    partners: Sequence[Any] = (
        None,
        [],
        ["did:web:partner.example"],
        ["did:web:partner.example", "did:key:z6Mk"],
        ["partner.example"],
        ["did:web:partner.example\n"],
        ["did:web:" + "a" * 153],
        ["did:web:" + "a" * 152],
        ["did:web:partn\u00e9r.example"],
        [""],
        [7],
        [None],
        "did:web:partner.example",
    )
    return {
        "description": (
            "What a Vouch Protocol SDK may put on a trace, and in which words. README.md says "
            "what each member is."
        ),
        "version": "1.0",
        "reasons": reasons(),
        "details": details(),
        "texts": texts(),
        "suites": suites(),
        "partners": [{"dids": dids, "taken": partners_taken(dids)} for dids in partners],
        "spans": [{**case, "span": span_of(case)} for case in spans],
    }


if __name__ == "__main__":
    write(HERE / "vector.json", build())
