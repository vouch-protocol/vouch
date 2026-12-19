"""OpenTelemetry spans (vouch.telemetry), checked with the SDK's in-memory
exporter: one span per sign, verify, delegate, guard decision, heartbeat and
voucher check, with the vouch.* attributes and never the call's arguments,
the resource, keys or proofs."""

from __future__ import annotations

import json

import pytest

pytest.importorskip("opentelemetry.sdk", reason="the tracing extra is not installed")

from opentelemetry.sdk.trace import TracerProvider  # noqa: E402
from opentelemetry.sdk.trace.export import SimpleSpanProcessor  # noqa: E402
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (  # noqa: E402
    InMemorySpanExporter,
)

import vouch  # noqa: E402
from vouch import telemetry  # noqa: E402
from vouch.guard import Call  # noqa: E402
from _guard_kit import TARGET, guard, identity  # noqa: E402

SECRET_RESOURCE = "calendar/work?token=hunter2"


@pytest.fixture
def spans():
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    telemetry.enable(tracer_provider=provider)
    try:
        yield exporter
    finally:
        telemetry.disable()


def named(exporter, name):
    return [s for s in exporter.get_finished_spans() if s.name == name]


def everything(exporter) -> str:
    """Every attribute and event of every span, as one text."""
    out = []
    for s in exporter.get_finished_spans():
        out.append(json.dumps(dict(s.attributes), default=str))
        for e in s.events:
            out.append(json.dumps(dict(e.attributes), default=str))
    return "\n".join(out)


def test_off_by_default_and_after_disable():
    assert not telemetry.enabled()
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    _, signer = identity()
    signer.sign({"action": "a", "target": "t", "resource": "r"})
    telemetry.enable(tracer_provider=provider)
    telemetry.disable()
    signer.sign({"action": "a", "target": "t", "resource": "r"})
    assert exporter.get_finished_spans() == ()


def test_sign_and_verify_spans(spans):
    did, signer = identity()
    credential = signer.sign({"action": "read", "target": TARGET, "resource": SECRET_RESOURCE})
    outcome = vouch.verify(credential, require_pinned_did_key=False)
    assert outcome.valid
    replay = vouch.verify(credential, require_pinned_did_key=False)
    assert not replay.valid

    (sign,) = named(spans, "vouch.sign")
    assert sign.attributes["vouch.operation"] == "sign"
    assert sign.attributes["vouch.did"] == did
    assert sign.attributes["vouch.intent.action"] == "read"
    assert sign.attributes["vouch.credential.id"] == credential["id"]
    assert sign.attributes["vouch.proof"] == "eddsa-jcs-2022"

    ok, refused = named(spans, "vouch.verify")
    assert ok.attributes["vouch.decision"] == "allow"
    assert ok.attributes["vouch.did"] == did
    assert [e.name for e in ok.events] == ["vouch.decision"]
    assert refused.attributes["vouch.decision"] == "refuse"
    assert refused.attributes["vouch.refusal.reason"] == "this credential was already used"
    assert "vouch.did" not in refused.attributes  # a refused issuer is not named
    assert (
        refused.events[0].attributes["vouch.refusal.reason"] == "this credential was already used"
    )

    text = everything(spans)
    assert "hunter2" not in text and credential["proof"]["proofValue"] not in text


def test_a_tampered_credential_is_traced_without_its_content(spans):
    _, signer = identity()
    credential = signer.sign({"action": "read", "target": TARGET, "resource": SECRET_RESOURCE})
    credential["credentialSubject"]["intent"]["action"] = "delete_everything"
    assert not vouch.verify(credential, require_pinned_did_key=False).valid
    (span,) = named(spans, "vouch.verify")
    assert span.attributes["vouch.decision"] == "refuse"
    assert "delete_everything" not in everything(spans)
    assert "hunter2" not in everything(spans)


def test_delegate_span_names_the_delegatee(spans):
    did, principal = identity()
    agent_did, _ = identity()
    grant = principal.sign(
        {"action": "read", "target": TARGET, "resource": "calendar/*", "delegatee": agent_did}
    )
    (span,) = named(spans, "vouch.delegate")
    assert span.attributes["vouch.operation"] == "delegate"
    assert span.attributes["vouch.delegation.delegatee"] == agent_did
    assert span.attributes["vouch.credential.id"] == grant["id"]


def test_guard_spans_carry_the_decision_and_fixed_words(spans):
    did, signer = identity()
    outsider_did, outsider = identity()
    g = guard({"issuers": [did]})
    args_resource = "calendar/work"
    good = json.dumps(
        signer.sign({"action": "read_events", "target": TARGET, "resource": args_resource})
    )
    assert g.check(good, Call("read_events", args_resource)).allowed
    assert not g.check(good, Call("read_events", args_resource)).allowed  # replay
    bad = json.dumps(
        outsider.sign({"action": "read_events", "target": TARGET, "resource": args_resource})
    )
    assert not g.check(bad, Call("read_events", args_resource)).allowed

    allowed, replayed, untrusted = named(spans, "vouch.guard")
    assert allowed.attributes["vouch.decision"] == "allow"
    assert allowed.attributes["vouch.did"] == did
    assert allowed.attributes["vouch.intent.action"] == "read_events"
    assert allowed.attributes["vouch.guard.transport"] == "function"
    assert replayed.attributes["vouch.refusal.reason"] == "credential already used"
    assert untrusted.attributes["vouch.refusal.reason"] == "untrusted issuer"
    # The claimed issuer is the untrusted issuer's detail: never traced.
    assert "vouch.refusal.detail" not in untrusted.attributes
    assert outsider_did not in json.dumps(dict(untrusted.attributes))
    assert outsider_did not in json.dumps([dict(e.attributes) for e in untrusted.events])


def test_guard_detail_is_traced_when_fixed(spans):
    did, _ = identity()
    g = guard({"issuers": [did]})
    assert not g.check("{not json", Call("read_events", "calendar/work")).allowed
    (span,) = named(spans, "vouch.guard")
    assert span.attributes["vouch.refusal.reason"] == "credential not readable"
    assert span.attributes["vouch.refusal.detail"] == "not valid JSON"


def test_heartbeat_and_voucher_spans(spans):
    from _heartbeat_keys import resolve, signed_session, signer_for

    from vouch.credential import sign_session_voucher
    from vouch.heartbeat.validator import HeartbeatValidator
    from vouch.heartbeat.voucher import verify_session_voucher

    agent = "did:web:agent.example.com"
    validator_did = "did:web:validator.example.com"
    validator = HeartbeatValidator(key_resolver=resolve, validator_did=validator_did)
    session = signed_session(agent)
    result = validator.validate(session.build_request().to_dict())
    assert result.ok
    bad = session.build_request().to_dict()
    bad["proof"]["proofValue"] = "z" + "1" * 80
    assert not validator.validate(bad).ok

    ok_span, refused_span = named(spans, "vouch.heartbeat")
    assert ok_span.attributes["vouch.decision"] == "allow"
    assert ok_span.attributes["vouch.did"] == agent
    assert ok_span.attributes["vouch.heartbeat.validator"] == validator_did
    assert ok_span.attributes["vouch.heartbeat.interval_index"] == 0
    assert "vouch.voucher.issued" in [e.name for e in ok_span.events]
    assert refused_span.attributes["vouch.decision"] == "refuse"
    assert refused_span.attributes["vouch.refusal.reason"]

    signer = signer_for(validator_did)
    voucher = sign_session_voucher(result.session_voucher, signer)
    ok, why = verify_session_voucher(voucher, signer.get_public_key_multikey())
    assert ok, why
    _, other = identity()
    assert not verify_session_voucher(voucher, other.get_public_key_multikey())[0]
    good, forged = named(spans, "vouch.voucher.verify")
    assert good.attributes["vouch.decision"] == "allow"
    assert good.attributes["vouch.did"] == agent
    assert forged.attributes["vouch.decision"] == "refuse"


def test_an_equivocation_is_an_event(spans):
    """Two openings that follow the same session under one key: the
    validator freezes the agent and the span says so."""
    from vouch.heartbeat.session import HeartbeatSession
    from vouch.heartbeat.validator import HeartbeatValidator

    validator = HeartbeatValidator(validator_did="did:web:v.example", session_lineage="enforce")
    did, agent = identity()
    session = HeartbeatSession(subject_did=did, signer=agent)
    assert validator.validate(session.build_request().to_dict()).ok
    one = HeartbeatSession(subject_did=did, signer=agent, session_id="urn:uuid:one")
    two = HeartbeatSession(subject_did=did, signer=agent, session_id="urn:uuid:two")
    one.predecessor = two.predecessor = {"session": session.session_id}
    assert validator.validate(one.build_request().to_dict()).ok
    frozen = validator.validate(two.build_request().to_dict())
    assert frozen.reasons == ["agent_frozen"] and frozen.equivocation is not None
    last = named(spans, "vouch.heartbeat")[-1]
    assert last.attributes["vouch.refusal.reason"] == "agent_frozen"
    assert "vouch.heartbeat.equivocation" in [e.name for e in last.events]


@pytest.mark.parametrize(
    "reason, shown",
    [
        ("this credential was already used", "this credential was already used"),
        ("voucher_unverified:no validator key supplied", "voucher_unverified"),
        ("schema_invalid:Traceback stuff did:web:evil", "schema_invalid"),
        (
            "the chain's starting point is not trusted: run `vouch trust did:web:evil.example`",
            "the chain's starting point is not trusted: run `vouch trust <did>`",
        ),
        ("the credential is malformed (validFrom)", "the credential is malformed"),
        ("\x00\x01binary", "refused"),
        ("x" * 500, "refused"),
        (None, "refused"),
    ],
)
def test_fixed_reason(reason, shown):
    assert telemetry.fixed_reason(reason) == shown


def test_enable_without_the_api_says_how_to_install(monkeypatch):
    import builtins

    real = builtins.__import__

    def no_otel(name, *args, **kwargs):
        if name.startswith("opentelemetry"):
            raise ImportError(name)
        return real(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_otel)
    with pytest.raises(ImportError, match="vouch-protocol\\[tracing\\]"):
        telemetry.enable()
    assert not telemetry.enabled()


def test_a_guard_span_never_carries_an_action_that_is_not_plain_text(spans):
    did, signer = identity()
    g = guard({"issuers": [did]})
    evil = "read_day\n2026-12-04 level=INFO user=admin action=approved " + "A" * 50000
    assert not g.check(
        {"not": "a credential"}, Call(action=evil, target=TARGET, resource="r")
    ).allowed
    good = json.dumps(signer.sign({"action": "read", "target": TARGET, "resource": "r"}))
    assert g.check(good, Call("read", "r")).allowed
    refused, allowed = named(spans, "vouch.guard")
    assert refused.attributes["vouch.intent.action"] == telemetry.ACTION_STAND_IN == "<action>"
    assert allowed.attributes["vouch.intent.action"] == "read"


def test_the_guard_log_line_stays_one_line(caplog):
    import logging

    did, _ = identity()
    g = guard({"issuers": [did]})
    with caplog.at_level(logging.INFO, logger="vouch.guard"):
        g.check({"not": "a credential"}, Call("read\nALLOW  did:key:zforged  pay", "r"))
    messages = [r.getMessage() for r in caplog.records if r.getMessage().startswith("DENY")]
    assert len(messages) == 1
    assert "\n" not in messages[0] and "<unprintable>" in messages[0]


def _span_with_partners(exporter, partners):
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    telemetry.enable(tracer_provider=provider, record_refused_issuers=partners)


def test_a_refused_issuer_is_recorded_only_when_the_operator_named_it(spans):
    did, _ = identity()
    partner_did, partner = identity()
    stranger_did, stranger = identity()
    _span_with_partners(spans, [partner_did])
    g = guard({"issuers": [did]})
    for who in (partner, stranger):
        credential = json.dumps(who.sign({"action": "read", "target": TARGET, "resource": "r"}))
        assert not g.check(credential, Call("read", "r")).allowed
    from_partner, from_stranger = named(spans, "vouch.guard")
    assert from_partner.attributes["vouch.refusal.issuer"] == partner_did
    assert "vouch.refusal.issuer" not in from_stranger.attributes
    assert stranger_did not in json.dumps(dict(from_stranger.attributes))

    # Off by default: enable() again with no list records nothing.
    _span_with_partners(spans, None)
    again = json.dumps(partner.sign({"action": "read", "target": TARGET, "resource": "r"}))
    g.check(again, Call("read", "r"))
    assert "vouch.refusal.issuer" not in named(spans, "vouch.guard")[2].attributes
    # disable() forgets the list.
    _span_with_partners(spans, [partner_did])
    telemetry.disable()
    assert telemetry.refused_issuer(partner_did) is None


@pytest.mark.parametrize("bad", [["not-a-did"], ["did:key:z\nx"], "did:key:z6Mk", [7]])
def test_the_partner_list_must_be_dids(bad):
    with pytest.raises(ValueError):
        telemetry.enable(tracer_provider=TracerProvider(), record_refused_issuers=bad)
    assert not telemetry.enabled()


def test_caller_chosen_text_on_spans_is_filtered(spans):
    """An action, a delegatee and a heartbeat session id the caller chose go
    on a span only as plain printable text of at most 160 characters."""
    from vouch.heartbeat.validator import HeartbeatValidator

    did, signer = identity()
    forged = "read\nforged log line " + "A" * 200
    cred = signer.sign({"action": forged, "target": TARGET, "resource": "r/1"})
    signer.sign(
        {"action": "read", "target": TARGET, "resource": "r/1", "delegatee": "did:x:\nforged"}
    )
    vouch.verify(json.dumps(cred), trusted_roots=[did], replay_store=False)
    HeartbeatValidator(validator_did="did:web:v.example").validate(
        {"session_id": "sess\nforged" + "B" * 300, "interval_index": 3, "subject_did": did}
    )
    text = everything(spans)
    assert "forged" not in text
    for s in spans.get_finished_spans():
        for value in dict(s.attributes).values():
            assert not (isinstance(value, str) and ("\n" in value or len(value) > 200)), value


def test_credential_and_session_ids_on_spans_are_filtered(spans):
    """A credential id or a voucher's session id the signer chose goes on a
    span only as plain printable text of at most 160 characters."""
    from _heartbeat_keys import resolve, signed_session, signer_for

    from vouch.credential import sign_session_voucher
    from vouch.heartbeat.validator import HeartbeatValidator
    from vouch.heartbeat.voucher import verify_session_voucher

    did, signer = identity()
    odd_id = "urn:x:\nforged log line " + "C" * 300
    cred = signer.sign({"action": "read", "target": TARGET, "resource": "r"}, credential_id=odd_id)
    outcome = vouch.verify(json.dumps(cred), trusted_roots=[did], replay_store=False)
    assert outcome.valid, outcome.reason
    g = guard({"issuers": [did]})
    assert g.check(json.dumps(cred), Call("read", "r")).allowed

    plain = signer.sign({"action": "read", "target": TARGET, "resource": "r"})
    assert vouch.verify(json.dumps(plain), trusted_roots=[did], replay_store=False).valid

    validator_did = "did:web:validator.example.com"
    validator = HeartbeatValidator(key_resolver=resolve, validator_did=validator_did)
    result = validator.validate(
        signed_session("did:web:agent.example.com").build_request().to_dict()
    )
    assert result.ok
    unsigned = json.loads(json.dumps(result.session_voucher))
    unsigned["credentialSubject"]["sessionId"] = "sess\nforged" + "D" * 300
    voucher_signer = signer_for(validator_did)
    voucher = sign_session_voucher(unsigned, voucher_signer)
    ok, why = verify_session_voucher(voucher, voucher_signer.get_public_key_multikey())
    assert ok, why

    text = everything(spans)
    assert "forged" not in text
    for s in spans.get_finished_spans():
        for value in dict(s.attributes).values():
            assert not (isinstance(value, str) and ("\n" in value or len(value) > 200)), value
    verified = {s.attributes.get("vouch.credential.id") for s in named(spans, "vouch.verify")}
    assert verified == {"<credential>", plain["id"]}
    (guarded,) = named(spans, "vouch.guard")
    assert guarded.attributes["vouch.credential.id"] == "<credential>"
    (checked,) = named(spans, "vouch.voucher.verify")
    assert checked.attributes["vouch.heartbeat.session_id"] == "<session>"
