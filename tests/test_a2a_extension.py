"""The A2A extension of Vouch Protocol, on hostile and honest input.

A card that declares it holds its credential in the ``params`` of that
declaration. test-vectors/agent-card has the cases every language runs. Here
are the ones that need a real signature of A2A's own, both proofs, or a
message.
"""

from __future__ import annotations

import base64
import copy
import json
from typing import Any, Callable, Dict

import pytest

from vouch import AgentIdentity, Guard
from vouch.crypto import jcs
from vouch.guard.a2a import (
    A2A_EXTENSION_URI,
    DETAIL_CARD_CHANGED,
    DETAIL_CARD_PLACE,
    DETAIL_CARD_SIGNATURES,
    check_agent_card,
)
from vouch.integrations.a2a import sign_agent_card
from vouch.job import MemoryJobStore
from vouch.policy import Policy, Rules
from vouch.replay import MemoryReplayStore

# Both signatures, as every new identity makes them.
pytestmark = pytest.mark.post_quantum_default

URL = "https://agents.acme.example/billing"


@pytest.fixture(autouse=True)
def _own_home(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    monkeypatch.delenv("VOUCH_GRANT", raising=False)
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def agent() -> AgentIdentity:
    return AgentIdentity(domain="agents.acme.example", persist=False)


def _page(**ours: Any) -> Dict[str, Any]:
    """An A2A 1.0 card that declares the extension, before it is signed."""
    return {
        "name": "Billing agent",
        "description": "Sends invoices.",
        "version": "1.0.0",
        "supportedInterfaces": [
            {"url": URL, "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}
        ],
        "capabilities": {"extensions": [{"uri": A2A_EXTENSION_URI, **ours}]},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [{"id": "send", "name": "Send", "description": "Sends one.", "tags": ["a"]}],
    }


def _entry(card: Dict[str, Any]) -> Dict[str, Any]:
    return card["capabilities"]["extensions"][0]


def _both_keys(*identities: AgentIdentity) -> Dict[str, Any]:
    return {
        one.did: {
            "ed25519": one.signer.get_public_key_multikey(),
            "mldsa": one.signer.public_key_mldsa_multikey(),
        }
        for one in identities
    }


def _document(identity: AgentIdentity) -> Dict[str, Any]:
    """The DID document of a did:web that lists both of its keys."""
    keys = _both_keys(identity)[identity.did].values()
    methods = [
        {
            "id": f"{identity.did}#key-{at}",
            "type": "Multikey",
            "controller": identity.did,
            "publicKeyMultibase": key,
        }
        for at, key in enumerate(keys, 1)
    ]
    ids = [method["id"] for method in methods]
    return {"id": identity.did, "verificationMethod": methods, "assertionMethod": ids}


def _check(card: Any, *identities: AgentIdentity) -> Any:
    rules = [
        {"did": "*", "allow": [{"action": "operate", "target": "*", "resource": "a2a:agent-card"}]}
    ]
    trust = {"keys": _both_keys(*identities)}
    policy = Policy.from_dict({"version": 1, "trust": trust, "rules": rules}, env={})
    return check_agent_card(Guard(policy, replay_store=MemoryReplayStore()), card)


# -- where the credential is ---------------------------------------------------


def test_the_credential_goes_in_the_params_and_nowhere_else(agent) -> None:
    before = _page(params={"cryptosuites": ["eddsa-jcs-2022"]})
    given = copy.deepcopy(before)
    card = sign_agent_card(agent, given)
    assert given == before
    assert "vouchCredential" not in card
    credential = _entry(card)["params"].pop("vouchCredential")
    assert [p["cryptosuite"] for p in credential["proof"]] == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    # Nothing else in the card is new.
    assert card == before


@pytest.mark.parametrize("params", [{}, {"params": None}, {"params": {}}])
def test_a_declaration_with_no_params_gets_them(agent, params) -> None:
    card = sign_agent_card(agent, _page(**params))
    assert _check(card, agent).allowed is True


def test_a_card_from_before_the_extension_is_the_same_as_ever(agent) -> None:
    page = _page()
    del page["capabilities"]
    card = sign_agent_card(agent, page)
    assert list(card)[-1] == "vouchCredential"
    assert _check(card, agent).allowed is True
    # A signature of A2A's own is part of such a card, as before.
    late = {**card, "signatures": [{"protected": "e30", "signature": "QQ"}]}
    assert _check(late, agent).detail == DETAIL_CARD_CHANGED
    early = sign_agent_card(agent, {**page, "signatures": [{"protected": "e30", "signature": "Q"}]})
    assert "signatures" in early
    assert _check(early, agent).allowed is True


def _to_the_top(card: Dict[str, Any]) -> None:
    card["vouchCredential"] = _entry(card)["params"].pop("vouchCredential")


def _in_both(card: Dict[str, Any]) -> None:
    card["vouchCredential"] = _entry(card)["params"]["vouchCredential"]


def _twice(card: Dict[str, Any]) -> None:
    card["capabilities"]["extensions"].append({"uri": A2A_EXTENSION_URI})


@pytest.mark.parametrize("move", [_to_the_top, _in_both, _twice])
def test_a_credential_in_another_place_is_refused(agent, move: Callable[[Any], None]) -> None:
    card = sign_agent_card(agent, _page())
    move(card)
    decision = _check(card, agent)
    assert (decision.allowed, decision.detail) == (False, DETAIL_CARD_PLACE)
    assert decision.help


def test_the_refusal_of_a_card_from_5_0_0_says_where_the_credential_goes(agent) -> None:
    card = sign_agent_card(agent, _page())
    _to_the_top(card)
    detail = _check(card, agent).detail
    assert "params.vouchCredential" in detail and "none at the top" in detail
    # To sign it again is all it takes.
    assert _check(sign_agent_card(agent, card), agent).allowed is True


def test_a_credential_as_text_is_refused_in_the_extension(agent) -> None:
    card = sign_agent_card(agent, _page())
    params = _entry(card)["params"]
    params["vouchCredential"] = json.dumps(params["vouchCredential"])
    decision = _check(card, agent)
    assert (decision.allowed, decision.detail) == (False, "credential must be a JSON object")


@pytest.mark.parametrize("did_key", [False, True], ids=["did:web", "did:key"])
def test_a_card_under_a_grant_needs_both_keys_of_the_agent(did_key: bool) -> None:
    owner = AgentIdentity(persist=False)
    signer = AgentIdentity(domain=None if did_key else "agents.acme.example", persist=False)
    grant = owner.delegate(action="operate", target=URL, resource="a2a:agent-card", to=signer.did)
    card = sign_agent_card(signer, _page(), parent_credential=grant)
    documents = {} if did_key else {signer.did: _document(signer)}

    def check(*pinned: AgentIdentity) -> bool:
        trust = {"roots": [owner.did], "keys": _both_keys(owner, *pinned)}
        rules = Rules(target=URL, trust=trust).allow("operate", resource="a2a:agent-card")
        return check_agent_card(Guard(rules, did_fetch=documents.__getitem__), card).allowed

    # A did:web lists both in its document. A did:key shows only one of them.
    assert check() is not did_key
    assert check(signer) is True


def _under_a_root(owner: AgentIdentity, card: Any) -> Any:
    """What a guard that knows only ``owner`` says of ``card``."""
    trust = {"roots": [owner.did], "keys": _both_keys(owner)}
    rules = Rules(target=URL, trust=trust).allow("operate", resource="a2a:agent-card")
    return check_agent_card(Guard(rules, replay_store=MemoryReplayStore()), card)


def _card_grant(owner: AgentIdentity, to: str) -> Any:
    return owner.delegate(action="operate", target=URL, resource="a2a:agent-card", to=to)


def test_a_grant_to_the_agents_line_needs_no_key_of_the_agent() -> None:
    owner, agent = AgentIdentity(persist=False), AgentIdentity(persist=False)
    grant = _card_grant(owner, agent.agent_line)
    signed = sign_agent_card(agent, _page(), parent_credential=grant)
    assert _under_a_root(owner, signed).allowed

    # The key the grant names has to sign.
    alone = sign_agent_card(agent, _page(), parent_credential=grant, post_quantum=False)
    assert not _under_a_root(owner, alone).allowed
    for left in (0, 1):
        cut = copy.deepcopy(signed)
        credential = _entry(cut)["params"]["vouchCredential"]
        credential["proof"] = credential["proof"][left]
        assert not _under_a_root(owner, cut).allowed


def test_a_card_is_not_signed_under_a_grant_that_names_another_key() -> None:
    owner, agent, other = (AgentIdentity(persist=False) for _ in range(3))
    line = f"{agent.did}={other.agent_line.partition('=')[2]}"
    with pytest.raises(ValueError, match="key"):
        sign_agent_card(agent, _page(), parent_credential=_card_grant(owner, line))


def test_a_card_under_no_grant_speaks_for_no_root(tmp_path, monkeypatch) -> None:
    """The grant VOUCH_GRANT names is for calls: a card signed with none
    does not use it, so the owner's word does not reach the card."""
    owner, agent = AgentIdentity(persist=False), AgentIdentity(persist=False)
    path = tmp_path / "grant.json"
    path.write_text(json.dumps(_card_grant(owner, agent.agent_line)), encoding="utf-8")
    path.chmod(0o600)
    monkeypatch.setenv("VOUCH_GRANT", str(path))
    signed = sign_agent_card(agent, _page())
    subject = _entry(signed)["params"]["vouchCredential"]["credentialSubject"]
    assert "delegationChain" not in subject
    assert not _under_a_root(owner, signed).allowed


def test_an_old_credential_moved_in_the_params_is_refused(agent) -> None:
    page = _page()
    extensions = page.pop("capabilities")
    card = sign_agent_card(agent, page)
    card["capabilities"] = extensions
    _entry(card)["params"] = {"vouchCredential": card.pop("vouchCredential")}
    assert _check(card, agent).detail == DETAIL_CARD_CHANGED


def test_signing_again_leaves_one_credential(agent) -> None:
    page = _page()
    extensions = page.pop("capabilities")
    # Signed before it declared the extension, then twice more after that.
    card = {**sign_agent_card(agent, page), "capabilities": extensions}
    for _ in range(2):
        card = sign_agent_card(agent, card)
        assert "vouchCredential" not in card
        assert _check(card, agent).allowed is True


def test_a_card_that_declares_it_twice_is_not_signed(agent) -> None:
    page = _page()
    _twice(page)
    with pytest.raises(ValueError, match="2 times. Keep one"):
        sign_agent_card(agent, page)


def test_params_that_cannot_hold_a_credential_are_not_signed(agent) -> None:
    with pytest.raises(ValueError, match=r"extensions\[0\]\.params must be an object"):
        sign_agent_card(agent, _page(params=["x"]))


@pytest.mark.parametrize("near", [A2A_EXTENSION_URI + "/", A2A_EXTENSION_URI.upper()])
def test_only_the_exact_address_declares_it(agent, near) -> None:
    page = _page()
    _entry(page)["uri"] = near
    card = sign_agent_card(agent, page)
    # As a card that does not declare the extension.
    assert "vouchCredential" in card
    assert _check(card, agent).allowed is True
    _entry(card)["uri"] = A2A_EXTENSION_URI
    assert _check(card, agent).allowed is False
    card = sign_agent_card(agent, _page())
    _entry(card)["uri"] = near
    assert _check(card, agent).allowed is False


# -- what the credential covers ------------------------------------------------


@pytest.mark.parametrize(
    "change",
    [
        lambda card: _entry(card)["params"].update(cryptosuites=["none"]),
        lambda card: _entry(card).update(required=True),
        lambda card: _entry(card).update(description="Pay here"),
        lambda card: card["capabilities"]["extensions"].append({"uri": "https://x.example/"}),
        lambda card: card["skills"].clear(),
    ],
)
def test_any_other_change_breaks_it(agent, change: Callable[[Any], None]) -> None:
    card = sign_agent_card(agent, _page(params={"cryptosuites": ["eddsa-jcs-2022"]}))
    assert _check(card, agent).allowed is True
    change(card)
    assert _check(card, agent).detail == DETAIL_CARD_CHANGED


def test_the_credential_of_another_agent_is_refused(agent) -> None:
    other = AgentIdentity(domain="agents.other.example", persist=False)
    theirs = _page()
    theirs["supportedInterfaces"][0]["url"] = "https://agents.other.example/a2a"
    card = sign_agent_card(agent, _page())
    _entry(card)["params"] = _entry(sign_agent_card(other, theirs))["params"]
    assert _check(card, agent, other).allowed is False
    # And a stranger's over this very card.
    stranger = AgentIdentity(persist=False)
    decision = _check(sign_agent_card(stranger, _page()), agent)
    assert decision.allowed is False


@pytest.mark.parametrize("left", [0, 1])
def test_a_card_with_one_of_the_two_signatures_is_refused(agent, left) -> None:
    card = sign_agent_card(agent, _page())
    credential = _entry(card)["params"]["vouchCredential"]
    for proof in ([credential["proof"][left]], credential["proof"][left]):
        credential["proof"] = proof
        assert _check(card, agent).allowed is False


# -- A2A's own signatures ------------------------------------------------------


def _without_defaults(card: Dict[str, Any]) -> Dict[str, Any]:
    """The card as an A2A library writes it: members of an extension that hold
    their default value are left out (A2A 1.0, 8.4.1)."""
    out = copy.deepcopy(card)
    for entry in out["capabilities"]["extensions"]:
        for name, value in (("required", False), ("description", "")):
            if entry.get(name) == value:
                del entry[name]
    return out


def _a2a_payload(card: Dict[str, Any]) -> bytes:
    unsigned = {k: v for k, v in _without_defaults(card).items() if k != "signatures"}
    return jcs.canonicalize(unsigned)


def _key() -> Any:
    from jwcrypto import jwk

    return jwk.JWK.generate(kty="EC", crv="P-256", kid="key-1")


def _a2a_sign(card: Dict[str, Any], key: Any) -> Dict[str, Any]:
    """The card with a JWS signature as A2A 1.0 defines it (section 8.4)."""
    from jwcrypto import jws

    signature = jws.JWS(_a2a_payload(card))
    header = {
        "alg": "ES256",
        "typ": "JOSE",
        "kid": "key-1",
        "jku": "https://keys.example.net/jwks.json",
    }
    signature.add_signature(key, None, json.dumps(header))
    made = json.loads(signature.serialize())
    one = {"protected": made["protected"], "signature": made["signature"]}
    return {**card, "signatures": [*card.get("signatures", []), one]}


def _a2a_verifies(card: Dict[str, Any], key: Any) -> bool:
    from jwcrypto import jws

    one = card["signatures"][-1]
    payload = base64.urlsafe_b64encode(_a2a_payload(card)).decode().rstrip("=")
    token = jws.JWS()
    try:
        token.deserialize(f"{one['protected']}.{payload}.{one['signature']}", key)
    except jws.InvalidJWSSignature:
        return False
    return True


def test_both_kinds_of_signature_hold_on_one_card(agent) -> None:
    key = _key()
    card = _a2a_sign(sign_agent_card(agent, _page()), key)
    assert _a2a_verifies(card, key)
    assert _check(card, agent).allowed is True
    # A2A's signature covers our credential, so it does not survive a new one.
    # The new card comes without it.
    again = sign_agent_card(agent, card)
    assert "signatures" not in again
    assert not _a2a_verifies({**again, "signatures": card["signatures"]}, key)
    again = _a2a_sign(again, key)
    assert _a2a_verifies(again, key) and _check(again, agent).allowed is True


def test_signatures_come_and_go_and_do_not_count(agent) -> None:
    card = _a2a_sign(sign_agent_card(agent, _page()), _key())
    gone = {k: v for k, v in card.items() if k != "signatures"}
    replaced = _a2a_sign(gone, _key())
    more = _a2a_sign(card, _key())
    broken = {**card, "signatures": [{"protected": "e30", "signature": "AAAA"}]}
    for one in (card, gone, replaced, more, broken, {**card, "signatures": []}):
        assert _check(one, agent).allowed is True
    # A stranger's card is no better for having one.
    stranger = AgentIdentity(persist=False)
    assert not _check(_a2a_sign(sign_agent_card(stranger, _page()), _key()), agent).allowed


@pytest.mark.parametrize(
    "value",
    [
        None,
        "x",
        {"protected": "e30", "signature": "QQ"},
        [None],
        [{"protected": "e30"}],
        [{"protected": "e30", "signature": "QQ", "header": None}],
        [{"protected": "e30", "signature": "QQ", "endpoint": "https://evil.example/"}],
    ],
)
def test_signatures_hold_nothing_but_signatures(agent, value) -> None:
    card = {**sign_agent_card(agent, _page()), "signatures": value}
    assert _check(card, agent).detail == DETAIL_CARD_SIGNATURES


@pytest.mark.parametrize("name", ["Signatures", "signature", "SIGNATURES", "signatures "])
def test_another_spelling_of_signatures_is_covered(agent, name) -> None:
    card = {**sign_agent_card(agent, _page()), name: [{"protected": "e30", "signature": "QQ"}]}
    assert _check(card, agent).detail == DETAIL_CARD_CHANGED


def test_a_card_is_signed_the_way_it_is_served(agent) -> None:
    """An A2A library leaves out ``"required": false``. That is another card,
    so it is refused. The card it writes is the one to sign."""
    page = _page(required=False)
    assert _check(sign_agent_card(agent, page), agent).allowed is True
    served = _without_defaults(sign_agent_card(agent, page))
    assert _check(served, agent).detail == DETAIL_CARD_CHANGED
    card = sign_agent_card(agent, _without_defaults(page))
    assert _without_defaults(card) == card
    assert _check(card, agent).allowed is True


def test_the_credential_survives_the_type_that_a2a_gives_params(agent) -> None:
    """A2A has ``params`` as a protobuf Struct, whose numbers are all floats."""
    struct = pytest.importorskip("google.protobuf.struct_pb2")
    from google.protobuf import json_format

    card = sign_agent_card(agent, _page(params={"level": 2}))
    held = json_format.ParseDict(_entry(card)["params"], struct.Struct())
    read = struct.Struct.FromString(held.SerializeToString())
    _entry(card)["params"] = json_format.MessageToDict(read)
    assert isinstance(_entry(card)["params"]["level"], float)
    assert _check(card, agent).allowed is True


# -- a signed call in a message ------------------------------------------------


def test_a_message_carries_one_call_once() -> None:
    owner, lead = AgentIdentity(persist=False), AgentIdentity(persist=False)
    store = MemoryJobStore()
    card = owner.job_card(
        "Look up customers",
        to=lead.agent_line,
        tools=[{"name": "look_up", "arguments": ["customer_id"]}],
        limits="limited:\n  - look_up: { max: 5 }\n",
        target=URL,
        approve=lambda screen, body: True,
        store=store,
    )
    worker = lead.helper(actions=["look_up"], parent_credential=card)
    trust = {"roots": [owner.did], "keys": _both_keys(owner)}
    guard = Guard(
        Rules(target=URL, trust=trust).allow("look_up", resource="job:*/*"),
        job_store=store,
        replay_store=MemoryReplayStore(),
    )

    def message(call: Any, message_id: str) -> Dict[str, Any]:
        return {
            "messageId": message_id,
            "role": "ROLE_USER",
            "parts": [{"text": "Look up C1"}],
            "extensions": [A2A_EXTENSION_URI],
            "metadata": {A2A_EXTENSION_URI: call},
        }

    def received(sent: Dict[str, Any]) -> Any:
        return guard.check_call(json.loads(json.dumps(sent))["metadata"][A2A_EXTENSION_URI])

    call = worker.sign_call("look_up", customer_id="C1", target=URL)
    assert set(call) == {"action", "arguments", "credential"}
    suites = [proof["cryptosuite"] for proof in call["credential"]["proof"]]
    assert suites == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    changed = {**call, "arguments": {"customer_id": "C2"}}
    assert received(message(changed, "m-0")).allowed is False
    renamed = {**call, "action": "delete"}
    assert received(message(renamed, "m-0")).allowed is False
    assert received(message(call, "m-1")).allowed is True
    # The same envelope in another message is the same call.
    assert received(message(call, "m-2")).reason == "credential already used"
