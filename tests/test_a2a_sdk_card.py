"""``sign_agent_card`` takes the ``AgentCard`` of A2A's own Python library, and
what it returns is what that library serves.

The tests with the real library run where ``a2a-sdk`` is installed, 0.3 or 1.x.
"""

from __future__ import annotations

import json
from typing import Any, Dict

import pytest

from vouch import AgentIdentity, Guard
from vouch.guard.a2a import check_agent_card
from vouch.integrations.a2a import A2A_EXTENSION_URI, sign_agent_card
from vouch.policy import Rules

# Sign as a person does: with both signatures, the real default.
pytestmark = pytest.mark.post_quantum_default

URL = "https://agents.acme.com/billing"


@pytest.fixture
def agent() -> AgentIdentity:
    return AgentIdentity(domain="agents.acme.com", persist=False)


def _passes(agent: AgentIdentity, card: Any) -> bool:
    keys = {
        agent.did: {
            "ed25519": agent.signer.get_public_key_multikey(),
            "mldsa": agent.signer.public_key_mldsa_multikey(),
        }
    }
    rules = Rules(target=URL, trust={"keys": keys}).allow("operate", resource="a2a:agent-card")
    return check_agent_card(Guard(rules), card).allowed


def _model(**changes: Any) -> Any:
    """Stands for the ``AgentCard`` of a2a-sdk 0.3: its serving can be changed."""

    class AgentCard:
        def __init__(self, card: Dict[str, Any]) -> None:
            self.card = card

        @classmethod
        def model_validate(cls, card: Dict[str, Any]) -> Any:
            return cls(json.loads(json.dumps(card)))

        def model_dump(self, **_how: Any) -> Dict[str, Any]:
            return {**self.card, **changes}

    AgentCard.__module__ = "a2a.types"
    return AgentCard


DECLARES = {"name": "x", "url": URL, "capabilities": {"extensions": [{"uri": A2A_EXTENSION_URI}]}}


def test_a_card_object_is_signed_as_it_is_served(agent: AgentIdentity) -> None:
    signed = sign_agent_card(agent, _model(protocolVersion="0.3.0")(DECLARES))
    assert signed["protocolVersion"] == "0.3.0" and _passes(agent, json.dumps(signed))


def test_a_card_that_would_be_served_in_another_way_is_refused(agent: AgentIdentity) -> None:
    served = iter(range(9))

    class Changing(_model()):  # type: ignore[misc]
        def model_dump(self, **_how: Any) -> Dict[str, Any]:
            return {**self.card, "version": str(next(served))}

    with pytest.raises(ValueError, match=r"sign_agent_card\(agent, json.loads\(text\)\)"):
        sign_agent_card(agent, Changing(DECLARES))


def test_a_card_object_has_to_declare_the_extension(agent: AgentIdentity) -> None:
    with pytest.raises(ValueError, match=r"extensions = \[AgentExtension\(uri=A2A_EXTENSION_URI"):
        sign_agent_card(agent, _model()({"name": "x", "url": URL}))


def test_text_and_dict_work_as_before(agent: AgentIdentity) -> None:
    for card in (DECLARES, json.dumps(DECLARES), {"name": "x", "url": URL}):
        assert _passes(agent, json.dumps(sign_agent_card(agent, card)))


def test_any_other_object_is_refused(agent: AgentIdentity) -> None:
    class AgentCard:
        pass

    with pytest.raises(TypeError):
        sign_agent_card(agent, AgentCard())


# -- the real library, 1.x


def _interfaces(*versions: str) -> Any:
    return [{"url": URL, "protocolBinding": "JSONRPC", "protocolVersion": v} for v in versions]


@pytest.mark.parametrize("versions", [("1.0",), ("1.0", "0.3"), ("0.3",)], ids="+".join)
@pytest.mark.parametrize(
    "more", [{}, {"params": {"n": 5, "f": 1.5, "z": None}}], ids=["", "params"]
)
def test_the_real_library(agent: AgentIdentity, versions: Any, more: Any) -> None:
    helpers = pytest.importorskip("a2a.server.request_handlers.response_helpers")
    types = pytest.importorskip("a2a.types")
    if not hasattr(helpers, "agent_card_to_dict"):
        pytest.skip("this is a2a-sdk 0.3")
    from google.protobuf.json_format import ParseDict

    card = ParseDict(
        {
            "name": "Billing agent",
            "supportedInterfaces": _interfaces(*versions),
            "capabilities": {"streaming": False},
            "signatures": [{"protected": "a", "signature": "b"}],
        },
        types.AgentCard(),
    )
    with pytest.raises(ValueError, match=r"extensions.append\(AgentExtension"):
        sign_agent_card(agent, card)
    extension = ParseDict({"uri": A2A_EXTENSION_URI, **more}, types.AgentExtension())
    card.capabilities.extensions.append(extension)
    before = card.SerializeToString(deterministic=True)

    signed = sign_agent_card(agent, card)
    assert card.SerializeToString(deterministic=True) == before
    assert _passes(agent, json.dumps(signed))
    # The library serves the very same card once it has read it back.
    served = helpers.agent_card_to_dict(
        ParseDict(signed, types.AgentCard(), ignore_unknown_fields=True)
    )
    assert served == signed and _passes(agent, json.dumps(served))


def test_the_route_of_the_real_library(agent: AgentIdentity) -> None:
    routes = pytest.importorskip("a2a.server.routes")
    pytest.importorskip("starlette")
    from a2a.types import AgentCard, AgentExtension
    from google.protobuf.json_format import ParseDict
    from starlette.applications import Starlette
    from starlette.testclient import TestClient

    card = ParseDict({"name": "x", "supportedInterfaces": _interfaces("1.0", "0.3")}, AgentCard())
    card.capabilities.extensions.append(AgentExtension(uri=A2A_EXTENSION_URI))
    signed = ParseDict(sign_agent_card(agent, card), AgentCard(), ignore_unknown_fields=True)
    client = TestClient(Starlette(routes=routes.create_agent_card_routes(signed)))
    assert _passes(agent, client.get("/.well-known/agent-card.json").text)


# -- the real library, 0.3


def test_the_real_library_of_a2a_0_3(agent: AgentIdentity) -> None:
    types = pytest.importorskip("a2a.types")
    if not hasattr(types.AgentCard, "model_dump"):
        pytest.skip("this is a2a-sdk 1.x")
    card = types.AgentCard(
        name="Billing agent",
        description="Sends invoices.",
        version="1.0.0",
        url=URL,
        capabilities=types.AgentCapabilities(streaming=False),
        default_input_modes=["text/plain"],
        default_output_modes=["text/plain"],
        skills=[],
    )
    with pytest.raises(ValueError, match=r"extensions = \[AgentExtension"):
        sign_agent_card(agent, card)
    card.capabilities.extensions = [types.AgentExtension(uri=A2A_EXTENSION_URI)]
    signed = sign_agent_card(agent, card)
    # As a2a-sdk 0.3 serves a card (a2a/server/apps/jsonrpc/jsonrpc_app.py).
    served = types.AgentCard.model_validate(signed).model_dump(exclude_none=True, by_alias=True)
    assert served == signed and _passes(agent, json.dumps(served))
