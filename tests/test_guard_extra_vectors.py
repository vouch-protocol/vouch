"""The guard's extras against the shared vectors they made: guard-late,
agent-card, other-calls, tool-listing, did-registry, telemetry-span and
spiffe/bindings.json. The stored files say what Python still does."""

from __future__ import annotations

import asyncio
import copy
import importlib.util
import json
from pathlib import Path

import pytest

VECTORS = Path(__file__).resolve().parents[1] / "test-vectors"


def _load(folder: str, script: str = "generate.py"):
    path = VECTORS / folder / script
    name = f"vectors_{folder}_{path.stem}".replace("-", "_")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _read(*parts: str):
    return json.loads(VECTORS.joinpath(*parts).read_text(encoding="utf-8"))


late, LATE = _load("guard-late"), _read("guard-late", "vector.json")
STEPS = _read("guard-late", "steps.json")
card, CARDS = _load("agent-card"), _read("agent-card", "vector.json")
other, CALLS = _load("other-calls"), _read("other-calls", "vector.json")
listing, LISTING = _load("tool-listing"), _read("tool-listing", "vector.json")
registry, REGISTRY = _load("did-registry"), _read("did-registry", "vector.json")
span, SPANS = _load("telemetry-span"), _read("telemetry-span", "vector.json")
spiffe, SPIFFE = _load("spiffe", "bindings_generate.py"), _read("spiffe", "bindings.json")


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Everything a case needs is in it."""
    import socket

    def refuse(*given, **named):
        raise AssertionError("a case asked the network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


def each(cases):
    return pytest.mark.parametrize("case", cases, ids=lambda case: case["name"])


def _for_python(case):
    if "python" not in case.get("languages", ["python"]):
        pytest.skip(case["why"])


def _as_stored(case, got):
    """Python gives what the case holds, or the case says that it does not yet.
    When Python then does, the file is out of date."""
    got = json.loads(json.dumps(got))
    if "python" in case.get("notYet", ()):
        gives = {**got, **{k: got["expect"][k] for k in ("allowed", "reason") if "expect" in got}}
        wants = {**case, **{k: case["expect"][k] for k in ("allowed", "reason") if "expect" in got}}
        compared = ("allowed", "reason") if "expect" in got else got
        assert any(gives[name] != wants[name] for name in compared), "run the generator again"
        pytest.skip("Python does not give this answer yet")
    assert got == {name: case[name] for name in got}


# -- guard-late ------------------------------------------------------------------


@each(LATE["cases"])
def test_late_the_guard_decides_as_the_vector_says(case):
    _for_python(case)
    _as_stored(case, late.decide(case))


@pytest.mark.parametrize("case", STEPS["cases"], ids=lambda case: case["case"])
def test_late_each_round_says_what_is_needed_next(case):
    whole = next(one for one in LATE["cases"] if one["name"] == case["case"])
    for number, one in enumerate(case["rounds"]):
        got = json.loads(json.dumps(late.step(whole, one["answers"])))
        assert got == one["reply"], number


def test_late_nothing_is_asked_or_marked_for_a_call_refused_before():
    """A registry is asked after the grants' epochs, an amount after that, and
    the replay store last."""
    order = LATE["order"]
    for case in LATE["cases"]:
        at = len(order) if case["by"] is None else order.index(case["by"])
        if "registry" in case["asked"]:
            assert at >= order.index("registry"), case["name"]
        if "amount" in case["asked"]:
            assert at >= order.index("amount"), case["name"]
        once = case.get("singleUse", case.get("call", {}).get("consume", True))
        assert (case["replay"] is not None) == (at >= order.index("used") and once), case["name"]


# -- agent-card ------------------------------------------------------------------


def test_card_the_extension_is_named_the_same_everywhere():
    from vouch.integrations.a2a import A2A_EXTENSION_URI

    assert A2A_EXTENSION_URI == CARDS["extension"]


@each(CARDS["cases"])
def test_card_the_guard_decides_as_the_vector_says(case):
    _as_stored(case, card.checked(case))


@each(CARDS["digests"])
def test_card_what_its_credential_must_name(case):
    _as_stored(case, card.read(json.loads(case["card"])))


def test_a_card_is_signed_as_the_vector_says():
    assert json.loads(json.dumps(card.signing())) == CARDS["signing"]


@each(CARDS["unreadable"])
def test_card_a_text_that_is_no_card_is_refused(case):
    from vouch.guard import Guard, Policy
    from vouch.guard.a2a import check_agent_card

    guard = Guard(Policy.from_dict(json.loads(case["policy"])))
    text = case["card"]
    for given in (text, text.encode()):
        decision = check_agent_card(guard, given)
        assert (decision.allowed, decision.reason) == (False, "credential not readable")
    if "signatures" in case["name"] and "there twice" not in case["name"]:
        # The same for the dict that a host makes of it. A dict has no name twice.
        assert not check_agent_card(guard, json.loads(text)).allowed


# -- other-calls -----------------------------------------------------------------


@each(CALLS["openai"])
def test_other_an_openai_tool_call(case):
    _as_stored(case, other.openai_call(case))


@each(CALLS["noFunction"])
def test_other_a_tool_call_without_a_function_is_refused(case):
    got = other.openai_call({**case, "resource": None, "amount": None})
    assert not got["expect"]["allowed"]


@each(CALLS["hasura"])
def test_other_the_hasura_webhook(case):
    _as_stored(case, other.hasura(case))


@each(CALLS["sessions"])
def test_other_the_hasura_session(case):
    assert other.session(case) == case["session"]


# -- tool-listing ----------------------------------------------------------------


@each(LISTING["tools"])
def test_listing_says_what_to_sign(case):
    pytest.importorskip("mcp")  # the texts come from vouch.guard.mcp
    assert listing.listed(case) == case["listed"]
    assert listing.defaults(case["tool"]) == case["defaults"]


@each(LISTING["tools"])
def test_listing_of_a_real_server(case):
    """The listing a client gets from a guarded server, on the installed SDK."""
    pytest.importorskip("mcp")
    import mcp.types as types
    from _mcp_kit import connect, lowlevel_server

    from vouch.guard.mcp import guard_server

    name = case["tool"]["name"]
    tool = types.Tool.model_validate(copy.deepcopy(case["tool"]))

    async def tools():
        return [tool]

    server = lowlevel_server("files", tools=tools)
    policy = {
        "version": 1,
        "target": "files",
        "trust": {"allowAnyIssuer": True},
        "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
    }
    guard_server(
        server,
        policy=policy,
        credential_hint=case["hint"],
        **{
            setting: {name: listing.setting(case[setting])}
            for setting in ("resource", "amount")
            if case[setting] is not None
        },
    )

    async def listed():
        async with connect(server) as client:
            return (await client.list_tools()).tools

    (got,) = asyncio.run(listed())
    assert got.model_dump(mode="json", by_alias=True, exclude_unset=True) == case["listed"]


@each(LISTING["instructions"])
def test_listing_the_instructions(case):
    pytest.importorskip("mcp")  # the texts come from vouch.guard.mcp
    assert listing.instructions(case) == case["text"]
    assert len(case["text"]) <= LISTING["maxInstructions"]


# -- did-registry ----------------------------------------------------------------


@each(REGISTRY["addresses"])
def test_registry_where_the_list_is(case):
    _as_stored(case, registry.address(case["did"]))


@each(REGISTRY["lists"])
def test_registry_what_a_list_says(case):
    _as_stored(case, {"revoked": registry.revoked(case)})


@each(REGISTRY["together"])
def test_registry_with_a_store_of_its_own(case):
    _as_stored(case, registry.together(case))


# -- telemetry-span --------------------------------------------------------------


@each(SPANS["spans"])
def test_span_of_an_operation(case):
    assert json.loads(json.dumps(span.span_of(case))) == case["span"]


def test_span_the_words_that_may_be_shown():
    # The agent card check adds its fixed words when it is imported.
    import vouch.guard.a2a  # noqa: F401
    from vouch import telemetry

    for case in SPANS["reasons"]:
        assert telemetry.fixed_reason(case["reason"]) == case["shown"], case
    for case in SPANS["details"]:
        assert span.detail_shown(case["detail"]) == case["shown"], case
    for case in SPANS["texts"]:
        assert telemetry.showable_action(case["text"]) == case["action"], case
        assert telemetry.showable_text(case["text"], "<session>") == case["other"], case
    for case in SPANS["suites"]:
        assert telemetry.proof_suite(case["credential"]) == case["shown"], case
    for case in SPANS["partners"]:
        assert span.partners_taken(case["dids"]) == case["taken"], case


def test_span_says_nothing_of_what_was_asked_for():
    """No resource, amount, proof or note, and no DID of a stranger."""
    for case in SPANS["spans"]:
        text = json.dumps(case["span"])
        for hidden in ("a-secret", "reports/", "proofValue", "live_pass_expired by", "\\n"):
            assert hidden not in text, case["name"]


# -- spiffe/bindings.json --------------------------------------------------------


@each(SPIFFE["ids"])
def test_spiffe_an_id(case):
    _as_stored(case, spiffe.id_of(case["id"]))


@each(SPIFFE["drafts"])
def test_spiffe_a_binding_before_it_is_signed(case):
    _as_stored(case, spiffe.draft_of(case))


@each(SPIFFE["checks"])
def test_spiffe_a_binding(case):
    assert spiffe.check_of(case) == case["expect"]


@each(SPIFFE["files"])
def test_spiffe_a_file_of_bindings(case, tmp_path):
    _as_stored(case, spiffe.file_of(case))
    # A server does not start with a file it cannot use as a whole.
    from vouch.identity.spiffe import SpiffeBindings

    file = case["file"]
    path = tmp_path / "bindings.json"
    path.write_bytes(
        spiffe.base64.b64decode(file["b64"]) if "b64" in file else file["text"].encode("utf-8")
    )
    if case["usable"] and not case["wrong"]:
        held = SpiffeBindings(path, trust_domains=case["trustDomains"])
        assert {did: held.spiffe_ids(did) for did in case["bound"]} == case["bound"]
    else:
        with pytest.raises(ValueError):
            SpiffeBindings(path, trust_domains=case["trustDomains"])


# -- the files themselves --------------------------------------------------------


@pytest.mark.parametrize(
    "made, stored",
    [
        (card, CARDS),
        (other, CALLS),
        (listing, LISTING),
        (registry, REGISTRY),
        (span, SPANS),
        (spiffe, SPIFFE),
        (late, {"vector.json": LATE, "steps.json": STEPS}),
    ],
    ids=["card", "other", "listing", "registry", "span", "spiffe", "late"],
)
def test_the_files_come_out_the_same_again(made, stored):
    if made is listing:
        pytest.importorskip("mcp")  # the texts come from vouch.guard.mcp
    assert json.loads(json.dumps(made.build())) == stored
