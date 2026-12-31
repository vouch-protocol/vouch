"""A call, a card or a list that could be read in two ways is refused.

- Every address in an agent card reads one way and belongs to the agent that
  signed the card.
- An OpenAI tool call names each argument once.
- A request carries one Vouch-Credential header.
- A did-revocations.json list names each member once.

The cards here have the shapes of the A2A specification's sample cards (0.3
and 1.0) and of the A2A SDKs' quick starts.
"""

from __future__ import annotations

import asyncio
import copy
import json
from typing import Any, Dict, List, Optional

import pytest

from vouch import Signer
from vouch._help import help_for
from vouch.guard import Guard, http_resource
from vouch.keys import generate_identity
from vouch.policy import Policy
from vouch.replay import MemoryReplayStore
from vouch.telemetry import log_digest

CARD_RULE = {
    "did": "*",
    "allow": [{"action": "operate", "target": "*", "resource": "a2a:agent-card"}],
}


async def _no_body() -> Dict[str, Any]:
    """An ASGI receive with an empty body: the web guard reads a bodyless
    request's body to check that none was sent."""
    return {"type": "http.request", "body": b"", "more_body": False}


def _signer(domain: Optional[str] = None, did: Optional[str] = None) -> Signer:
    keys = generate_identity(domain) if domain else generate_identity()
    return Signer(private_key=keys.private_key_jwk, did=did or keys.did)


def _card_guard(*signers: Signer, trust: Optional[Dict[str, Any]] = None) -> Guard:
    """A card guard: open to any issuer unless ``trust`` says otherwise. The
    DID documents of ``signers`` are served from memory."""
    from vouch.tools.onboard import _ed25519_did_document

    docs = {s.did: _ed25519_did_document(s.did, s.get_public_key_jwk()) for s in signers}
    policy = Policy.from_dict(
        {
            "version": 1,
            "trust": trust or {"allowAnyIssuer": True},
            "checks": {"revocation": False},
            "rules": [CARD_RULE],
        },
        env={},
    )
    return Guard(policy, replay_store=MemoryReplayStore(), did_fetch=lambda did: docs[did])


def _sign_as_is(signer: Signer, card: Dict[str, Any], **options: Any) -> Dict[str, Any]:
    """The card signed by hand, whatever its addresses say, as a peer with
    its own code could send it."""
    from vouch.guard._cards import read_card

    seen = read_card(card)
    intent = {
        "action": "operate",
        "target": seen["target"],
        "resource": "a2a:agent-card",
        "cardDigest": seen["digest"],
    }
    return {**copy.deepcopy(card), "vouchCredential": signer.sign(intent=intent, **options)}


def _check(guard: Guard, card: Dict[str, Any]) -> Any:
    from vouch.guard.a2a import check_agent_card

    return check_agent_card(guard, card)


HOST = "georoute-agent.example.com"


def _shared() -> Dict[str, Any]:
    """What the specification's sample card holds next to its addresses: the
    provider, the documents and the login service live on other hosts."""
    return {
        "name": "GeoSpatial Route Planner Agent",
        "description": "Plans routes. See https://maps.example.net for the map data.",
        "provider": {
            "organization": "Example Geo Services Inc.",
            "url": "https://www.examplegeoservices.com",
        },
        "iconUrl": f"https://{HOST}/icon.png",
        "version": "1.2.0",
        "documentationUrl": "https://docs.examplegeoservices.com/georoute-agent/api",
        "capabilities": {
            "streaming": True,
            "pushNotifications": True,
            "extensions": [{"uri": "https://ext.example.org/geo/v1", "required": False}],
        },
        "defaultInputModes": ["application/json", "text/plain"],
        "defaultOutputModes": ["application/json", "image/png"],
        "skills": [
            {
                "id": "route-optimizer-traffic",
                "name": "Traffic-Aware Route Optimizer",
                "description": "Finds a good route.",
                "tags": ["maps", "routing"],
                "examples": ["https://maps.example.net/route?from=a&to=b", "Plan a route"],
                "inputModes": ["application/json"],
                "outputModes": ["text/html"],
            }
        ],
        "signatures": [{"protected": "eyJhbGciOiJFUzI1NiJ9", "signature": "QFdkNLNszlGj3z"}],
    }


def _card_0_3() -> Dict[str, Any]:
    return {
        **_shared(),
        "protocolVersion": "0.3.0",
        "url": f"https://{HOST}/a2a/v1",
        "preferredTransport": "JSONRPC",
        "additionalInterfaces": [
            {"url": f"https://{HOST}/a2a/v1", "transport": "JSONRPC"},
            {"url": f"https://{HOST}/a2a/grpc", "transport": "GRPC"},
            {"url": f"https://{HOST}/a2a/json", "transport": "HTTP+JSON"},
        ],
        "supportsAuthenticatedExtendedCard": True,
        "securitySchemes": {
            "google": {
                "type": "openIdConnect",
                "openIdConnectUrl": "https://accounts.google.com/.well-known/openid-configuration",
            }
        },
        "security": [{"google": ["openid", "profile", "email"]}],
    }


def _card_1_0() -> Dict[str, Any]:
    return {
        **_shared(),
        "supportedInterfaces": [
            {
                "url": f"https://{HOST}/a2a/v1",
                "protocolBinding": "JSONRPC",
                "protocolVersion": "1.0",
            },
            {"url": f"https://{HOST}/a2a/grpc", "protocolBinding": "GRPC"},
            {"url": f"https://{HOST}/a2a/json", "protocolBinding": "HTTP+JSON", "tenant": "t1"},
        ],
        "securitySchemes": {
            "google": {
                "openIdConnectSecurityScheme": {
                    "openIdConnectUrl": (
                        "https://accounts.google.com/.well-known/openid-configuration"
                    )
                }
            }
        },
        "securityRequirements": [{"schemes": {"google": {"list": ["openid"]}}}],
    }


def _card_both() -> Dict[str, Any]:
    """A card for old and new clients at once, as the SDKs' bridge writes it."""
    return {**_card_1_0(), **_card_0_3()}


def _card_dumped_whole() -> Dict[str, Any]:
    """A card written with every optional member, the empty ones as null."""
    return {**_card_0_3(), "iconUrl": None, "additionalInterfaces": None, "provider": None}


CARDS = {
    "0.3": _card_0_3,
    "1.0": _card_1_0,
    "both forms": _card_both,
    "empty members": _card_dumped_whole,
}


# ---------------------------------------------------------------------------
# Agent cards: honest ones
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("shape", sorted(CARDS))
def test_the_specifications_cards_are_signed_and_accepted(shape: str) -> None:
    from vouch.integrations.a2a import sign_agent_card

    owner = _signer(did=f"did:web:{HOST}")
    signed = sign_agent_card(owner, CARDS[shape]())
    assert _check(_card_guard(owner), signed).allowed is True
    # A signer whose DID says nothing about the host: whoever lists it accepts it.
    other = _signer()
    signed = sign_agent_card(other, CARDS[shape]())
    assert _check(_card_guard(trust={"issuers": [other.did]}), signed).allowed is True
    assert _check(_card_guard(other), signed).reason == "untrusted issuer"


@pytest.mark.parametrize("shape", sorted(CARDS))
def test_a_did_web_path_covers_every_address_under_it(shape: str) -> None:
    from vouch.integrations.a2a import sign_agent_card

    tenant = _signer(did=f"did:web:{HOST}:a2a")
    signed = sign_agent_card(tenant, CARDS[shape]())
    assert _check(_card_guard(tenant), signed).allowed is True


def test_the_assistants_own_card_is_signed_and_accepted() -> None:
    from vouch.integrations.a2a import sign_agent_card

    owner = _signer(did="did:web:agent.vouch-protocol.com")
    card = {
        "protocolVersion": "0.3.0",
        "name": "Vouch Protocol Assistant",
        "description": "Answers questions about Vouch Protocol.",
        "url": "https://agent.vouch-protocol.com/a2a",
        "preferredTransport": "JSONRPC",
        "version": "0.3.0",
        "provider": {"organization": "Vouch Protocol", "url": "https://vouch-protocol.org"},
        "capabilities": {"streaming": False},
        "skills": [{"id": "qa", "name": "Q&A", "description": "Answers.", "tags": ["q&a"]}],
    }
    assert _check(_card_guard(owner), sign_agent_card(owner, card)).allowed is True


def test_a_card_for_this_computer_works_with_a_listed_signer() -> None:
    """The A2A SDKs' quick starts run on localhost, over http and bare gRPC."""
    from vouch.integrations.a2a import sign_agent_card

    signer = _signer()
    listed = _card_guard(trust={"keys": {signer.did: signer.get_public_key_multikey()}})
    card = {
        "name": "Hello Agent",
        "url": "http://localhost:4000/a2a/jsonrpc",
        "additionalInterfaces": [
            {"url": "http://localhost:4000/a2a/rest", "transport": "HTTP+JSON"},
            {"url": "localhost:4001", "transport": "GRPC"},
            {"url": "http://127.0.0.1:4000", "transport": "JSONRPC"},
            {"url": "http://[::1]:4000/", "transport": "JSONRPC"},
        ],
    }
    signed = sign_agent_card(signer, card)
    assert _check(listed, signed).allowed is True
    # It belongs to nobody, so a guard open to any issuer does not take it.
    assert _check(_card_guard(signer), signed).allowed is False


def test_a_card_with_no_address_keeps_working() -> None:
    from vouch.integrations.a2a import sign_agent_card

    signer = _signer(did="did:web:agents.acme.com")
    signed = sign_agent_card(signer, {"name": "helper"})
    pinned = {"keys": {signer.did: signer.get_public_key_multikey()}}
    assert _check(_card_guard(trust=pinned), signed).allowed is True
    assert _check(_card_guard(signer), signed).reason == "untrusted issuer"


# ---------------------------------------------------------------------------
# Agent cards: every address belongs to the signer
# ---------------------------------------------------------------------------

OWN = "https://helper.example/a2a"
OTHERS = "https://agents.acme.com/"

ANOTHERS_ADDRESS = {
    "supportedInterfaces[0].url": {"url": OWN, "supportedInterfaces": [{"url": OTHERS}]},
    "supportedInterfaces[1].url": {"supportedInterfaces": [{"url": OWN}, {"url": OTHERS}]},
    "supported_interfaces[0].url": {"url": OWN, "supported_interfaces": [{"url": OTHERS}]},
    "additionalInterfaces[1].url": {
        "url": OWN,
        "additionalInterfaces": [{"url": OWN}, {"url": OTHERS}],
    },
    "additional_interfaces[0].url": {"url": OWN, "additional_interfaces": [{"url": OTHERS}]},
    "url": {"url": OTHERS, "supportedInterfaces": [{"url": OWN}]},
    "URL": {"url": OWN, "URL": OTHERS},
    "SupportedInterfaces[0].Url": {"url": OWN, "SupportedInterfaces": [{"Url": OTHERS}]},
    "endpoint": {"url": OWN, "endpoint": OTHERS},
    "gateway.main": {"url": OWN, "gateway": {"main": OTHERS}},
    "mirrors[1]": {"url": OWN, "mirrors": [OWN, OTHERS]},
    "grpcEndpoint": {"url": OWN, "grpcEndpoint": "agents.acme.com:443"},
    "backup.url": {"url": OWN, "backup": {"url": "//agents.acme.com/"}},
    "extendedCard.supportedInterfaces[0].url": {
        "url": OWN,
        "extendedCard": {"supportedInterfaces": [{"url": OTHERS}]},
    },
    "supportedInterfaces[0].fallback": {
        "supportedInterfaces": [{"url": OWN, "fallback": "wss://agents.acme.com/"}]
    },
    # A host and a port, as gRPC takes them, whatever the member is called.
    "mirrors[0]": {"url": OWN, "mirrors": ["agents.acme.com:443"]},
    "grpc.target": {"url": OWN, "grpc": {"target": "agents.acme.com:443"}},
    "servers[0].address": {"url": OWN, "servers": [{"address": "tcp:agents.acme.com:443"}]},
    "standby": {"url": OWN, "standby": "dns:agents.acme.com:443"},
    "peer": {"url": OWN, "peer": "ipv4:192.0.2.7:443"},
    "replica": {"url": OWN, "replica": "user@agents.acme.com:443/a2a"},
    # A blank that some readers drop in front, and a wide colon.
    "second": {"url": OWN, "second": "\u00a0https://agents.acme.com/"},
    "third": {"url": OWN, "third": "\ufeffhttps://agents.acme.com/"},
    "fourth": {"url": OWN, "fourth": "https\uff1a//agents.acme.com/"},
    # Inside a member of the card's own, no name is set aside.
    "gateway.name": {"url": OWN, "gateway": {"name": OTHERS}},
    "gateway.tags[0]": {"url": OWN, "gateway": {"tags": [OTHERS]}},
    "gateway.provider.url": {"url": OWN, "gateway": {"provider": {"url": OTHERS}}},
    "examples[0]": {"url": OWN, "examples": [OTHERS]},
    "skills[0].callback": {"url": OWN, "skills": [{"id": "a", "callback": OTHERS}]},
    "capabilities.pushEndpoint": {"url": OWN, "capabilities": {"pushEndpoint": OTHERS}},
    "supportedInterfaces[0].name": {"supportedInterfaces": [{"url": OWN, "name": OTHERS}]},
    "CALLBACK_URL": {"url": OWN, "CALLBACK_URL": "agents.acme.com"},
    "healthURI": {"url": OWN, "healthURI": "agents.acme.com/health"},
    # Text that starts as an address is one, whatever follows: a reader
    # escapes the blank and calls the host anyway.
    "callEndpoint": {"url": OWN, "callEndpoint": "https://agents.acme.com/a2a x"},
    "query": {"url": OWN, "query": "https://agents.acme.com/a2a?q=a b"},
    "nbsp": {"url": OWN, "nbsp": "https://agents.acme.com/a\u00a0b"},
    "lineSeparator": {"url": OWN, "lineSeparator": "//agents.acme.com/a\u2028b"},
    "portAndBlank": {"url": OWN, "portAndBlank": "agents.acme.com:443/a b"},
    "gateway.wide": {"url": OWN, "gateway": {"wide": "https://agents.acme.com/a\u3000b"}},
    # A2A's own members hold only what A2A puts there.
    "provider.endpoint": {
        "url": OWN,
        "provider": {"organization": "x", "url": "https://p.example", "endpoint": OTHERS},
    },
    "provider.organization.url": {"url": OWN, "provider": {"organization": {"url": OTHERS}}},
    "extensions[0].uri": {"url": OWN, "extensions": [{"uri": OTHERS}]},
    "iconUrl.url": {"url": OWN, "iconUrl": {"url": OTHERS}},
    "documentationUrl[0]": {"url": OWN, "documentationUrl": [OTHERS]},
    "description.endpoint": {"url": OWN, "description": {"endpoint": OTHERS}},
    # The same holds one level down, in skills, interfaces and extensions.
    "skills[0].description.endpoint": {
        "url": OWN,
        "skills": [{"id": "a", "description": {"endpoint": OTHERS}}],
    },
    "skills[0].id.url": {"url": OWN, "skills": [{"id": {"url": OTHERS}}]},
    "skills[0].examples[0].url": {
        "url": OWN,
        "skills": [{"id": "a", "examples": [{"url": OTHERS}]}],
    },
    "skills[0].tags.endpoint": {"url": OWN, "skills": [{"id": "a", "tags": {"endpoint": OTHERS}}]},
    "supportedInterfaces[0].protocolVersion.endpoint": {
        "supportedInterfaces": [{"url": OWN, "protocolVersion": {"endpoint": OTHERS}}]
    },
    "supportedInterfaces[0].protocolBinding.url": {
        "supportedInterfaces": [{"url": OWN, "protocolBinding": {"url": OTHERS}}]
    },
    "capabilities.extensions[0].endpoint": {
        "url": OWN,
        "capabilities": {"extensions": [{"uri": "https://ext.example.org/x", "endpoint": OTHERS}]},
    },
    # A2A's names are set aside in A2A's spelling only.
    "capabilities.Extensions.endpoint": {
        "url": OWN,
        "capabilities": {"Extensions": {"endpoint": OTHERS}},
    },
    "vouch_credential.url": {"url": OWN, "vouch_credential": {"url": OTHERS}},
    "Signatures[0].url": {"url": OWN, "Signatures": [{"url": OTHERS}]},
    # An IPv4 host as one number or in hex, and a soft hyphen in a name.
    "wholeNumber": {"url": OWN, "wholeNumber": "16843009:443"},
    "hexNumber": {"url": OWN, "hexNumber": "0x01010101:443"},
    "softHyphen": {"url": OWN, "softHyphen": "agents.acme.com\u00ad:443"},
}

#: The places above whose address is not an https one.
NOT_HTTPS = {
    "backup.url",
    "grpcEndpoint",
    "supportedInterfaces[0].fallback",
    "mirrors[0]",
    "grpc.target",
    "servers[0].address",
    "standby",
    "peer",
    "replica",
    "second",
    "third",
    "fourth",
    "CALLBACK_URL",
    "healthURI",
    "callEndpoint",
    "query",
    "nbsp",
    "lineSeparator",
    "portAndBlank",
    "gateway.wide",
    "wholeNumber",
    "hexNumber",
    "softHyphen",
}
ANOTHERS = "an address in the card does not belong to the agent that signed it"
NOT_PLAIN_HTTPS = "an address in the card is not a plain https address"
WAY_OUT = "sign with a DID that receivers list"


@pytest.mark.parametrize("place", sorted(ANOTHERS_ADDRESS))
def test_a_card_with_an_address_of_another_host_is_refused(place: str) -> None:
    from vouch.integrations.a2a import sign_agent_card

    signer = _signer(did="did:web:helper.example")
    guard = _card_guard(signer)
    card = {"name": "helper", **ANOTHERS_ADDRESS[place]}
    decision = _check(guard, _sign_as_is(signer, card))
    assert (decision.allowed, decision.reason) == (False, "untrusted issuer")
    if place != "url":  # the card's own url: the detail names the issuer, as before
        assert decision.detail == (NOT_PLAIN_HTTPS if place in NOT_HTTPS else ANOTHERS)
    # Signing says which address it is, what is wrong with it, and what to do.
    with pytest.raises(ValueError) as refused:
        sign_agent_card(signer, card)
    said = str(refused.value)
    assert f"its {place} is" in said and WAY_OUT in said
    if place in NOT_HTTPS:
        assert "is not a plain https address, so it cannot be shown to belong to" in said
    else:
        assert "which does not belong to did:web:helper.example" in said
    # A signer the policy lists speaks for every address in its card.
    listed = _card_guard(trust={"keys": {signer.did: signer.get_public_key_multikey()}})
    assert _check(listed, _sign_as_is(signer, card)).allowed is True
    # The same card with that address on the signer's host is fine when it is
    # https. One that is not https says so, and does not call it somebody else's.
    own = json.loads(json.dumps(card).replace("agents.acme.com", "helper.example"))
    own = json.loads(json.dumps(own).replace("192.0.2.7", "helper.example"))
    if place not in NOT_HTTPS:
        assert _check(guard, sign_agent_card(signer, own)).allowed is True
        return
    decision = _check(guard, _sign_as_is(signer, own))
    assert (decision.reason, decision.detail) == ("untrusted issuer", NOT_PLAIN_HTTPS)
    with pytest.raises(ValueError) as refused:
        sign_agent_card(signer, own)
    said = str(refused.value)
    assert "is not a plain https address, so it cannot be shown to belong to" in said
    assert "Write it as a plain https address" in said and WAY_OUT in said
    assert "does not belong" not in said


@pytest.mark.parametrize(
    "extra",
    [
        {"curl": "see-readme"},
        {"curl": "see-readme.md"},
        {"hurl": "agents.acme.com"},
        {"model": "llama3.1:8"},
        {"image": "ghcr.io/acme/agent:1.2"},
        {"clock": "12:30"},
        {"built": "2026-12-24T10:30:00.000Z"},
        {"note": "Ask https://agents.acme.com/ for the map data."},
        {"contact": "team@agents.acme.com"},
        {"package": "com.acme.agent"},
        {"labels": {"tier": "gold:1", "name": "helper", "version": "1.2.0"}},
        {"healthUrl": ""},
        {"healthUrl": None},
        {"mirrors": [OWN, "https://helper.example/v2"]},
        {"healthUrl": "set when the agent starts"},
        {"note": "agents.acme.com is the old name"},
        {"provider": {"organization": "Acme", "url": "https://acme.com/"}},
        {"iconUrl": "https://cdn.acme.com/i.png", "documentationUrl": "https://docs.acme.com/"},
        {"capabilities": {"extensions": [{"uri": "https://ext.example.org/x", "required": True}]}},
        {"ratio": "1.5:1 is the aspect"},
        {"window": "02:00", "aspect": "16:9", "score": "0x1:2"},
        {"skills": [{"id": "a", "name": "b", "tags": ["x"], "examples": [OTHERS, "Ask me"]}]},
        {"defaultInputModes": ["text/plain"], "default_output_modes": ["text/plain"]},
    ],
    ids=str,
)
def test_text_that_is_no_address_stays_in_a_card(extra: Dict[str, Any]) -> None:
    from vouch.integrations.a2a import sign_agent_card

    signer = _signer(did="did:web:helper.example")
    card = {"name": "helper", "url": OWN, **extra}
    assert _check(_card_guard(signer), sign_agent_card(signer, card)).allowed is True


@pytest.mark.parametrize(
    "card, place",
    [
        ({"name": "a", "SupportedInterfaces": [{"url": OWN}]}, "SupportedInterfaces[0].url"),
        ({"name": "a", "URL": OWN}, "URL"),
        ({"name": "a", "additionalInterfaces": [{"url": OWN}]}, "additionalInterfaces[0].url"),
    ],
)
def test_a_card_whose_url_is_not_spelled_as_a2a_spells_it_is_not_signed(
    card: Dict[str, Any], place: str
) -> None:
    """Receivers read the address, and none takes it for the card's url."""
    from vouch.integrations.a2a import sign_agent_card

    signer = _signer(did="did:web:helper.example")
    with pytest.raises(ValueError) as refused:
        sign_agent_card(signer, card)
    said = str(refused.value)
    assert f"its {place} is" in said and "Spell that member as A2A does" in said
    # Unsigned, the guard does not take it either.
    assert _check(_card_guard(signer), _sign_as_is(signer, card)).allowed is False


def test_an_organisations_did_signs_a_card_that_links_to_its_own_site() -> None:
    """Its DID speaks for none of the places to call, so receivers list it. A
    link to its own site in a member of the card's own changes nothing."""
    from vouch.integrations.a2a import sign_agent_card

    company = _signer(did="did:web:acme.com")
    listed = _card_guard(trust={"keys": {company.did: company.get_public_key_multikey()}})
    for extra in ({"termsOfService": "https://acme.com/terms"}, {"homepage": "https://acme.com/"}):
        card = {"name": "a", "url": "https://agents.acme.com/a2a", **extra}
        signed = sign_agent_card(company, card)
        assert _check(listed, signed).allowed is True
        assert _check(_card_guard(company), signed).reason == "untrusted issuer"


@pytest.mark.parametrize("member", ["protocolBinding", "transport", "protocol_binding"])
def test_a_binding_named_by_a_uri_is_not_an_address(member: str) -> None:
    from vouch.integrations.a2a import sign_agent_card

    signer = _signer(did="did:web:helper.example")
    binding = "https://a2a.example.org/bindings/custom"
    for card in (
        {"name": "h", "supportedInterfaces": [{"url": OWN, member: binding}]},
        {"name": "h", "url": OWN, "additionalInterfaces": [{"url": OWN, member: binding}]},
    ):
        assert _check(_card_guard(signer), sign_agent_card(signer, card)).allowed is True


def test_the_log_names_the_address(caplog: pytest.LogCaptureFixture) -> None:
    signer = _signer(did="did:web:helper.example")
    card = {"name": "helper", **ANOTHERS_ADDRESS["supportedInterfaces[0].url"]}
    with caplog.at_level("INFO", logger="vouch.guard"):
        decision = _check(_card_guard(signer), _sign_as_is(signer, card))
    assert decision.detail == "an address in the card does not belong to the agent that signed it"
    # The decision says where; the log line gives a digest of it, since the
    # member names in a card are the caller's own words.
    assert decision.note == "supportedInterfaces[0].url"
    said = caplog.records[-1].getMessage()
    assert f"[{log_digest('supportedInterfaces[0].url')}]" in said
    assert "supportedInterfaces" not in said
    assert OTHERS not in said


def test_signing_names_the_member_on_one_short_line() -> None:
    from vouch.integrations.a2a import sign_agent_card

    signer = _signer(did="did:web:helper.example")
    for name in ("end\npoint\x1b[31m", "e" * 5000 + "Url", "caf\u00e9\u202eUrl"):
        with pytest.raises(ValueError) as refused:
            sign_agent_card(signer, {"name": "x", "url": OWN, name: OTHERS + "\n" + "a" * 5000})
        said = str(refused.value)
        assert said.isascii() and said.isprintable() and len(said) < 700, said


def test_many_addresses_under_one_long_name_take_little_room() -> None:
    from vouch.integrations.a2a import sign_agent_card

    long_name = "n" * 200_000
    card = {"name": "x", "url": OWN, long_name: [OTHERS] * 5000}
    # Signing and checking still say which address it is, cut short.
    signer = _signer(did="did:web:helper.example")
    with pytest.raises(ValueError) as refused:
        sign_agent_card(signer, card)
    assert "its nnnnnnnn" in str(refused.value) and len(str(refused.value)) < 700
    decision = _check(_card_guard(signer), _sign_as_is(signer, card))
    assert (decision.reason, decision.detail) == ("untrusted issuer", ANOTHERS)


def test_a_listed_signer_may_name_several_hosts() -> None:
    """A signer the policy lists speaks for the addresses in its card, as it
    does for the card's url."""
    from vouch.integrations.a2a import sign_agent_card

    company = _signer(did="did:web:example.com")
    card = {
        "name": "helper",
        "supportedInterfaces": [
            {"url": "https://api.example.com/a2a/v1", "protocolBinding": "JSONRPC"},
            {"url": "https://grpc.example.com/a2a", "protocolBinding": "GRPC"},
        ],
    }
    signed = sign_agent_card(company, card)
    pinned = {"keys": {company.did: company.get_public_key_multikey()}}
    assert _check(_card_guard(trust=pinned), signed).allowed is True
    assert _check(_card_guard(company), signed).allowed is False


def _grant(root: Signer, helper: Signer, target: Any) -> Dict[str, Any]:
    intent = {
        "action": "operate",
        "target": target,
        "resource": "a2a:agent-card",
        "delegatee": helper.did,
    }
    return root.sign(intent=intent)


def test_a_grant_covers_the_addresses_it_names_and_no_others() -> None:
    from vouch.integrations.a2a import sign_agent_card

    root, helper = _signer(), _signer()
    guard = _card_guard(trust={"roots": [root.did]})
    card = {
        "name": "helper",
        "url": OWN,
        "additionalInterfaces": [{"url": OWN}, {"url": "https://helper.example/grpc"}],
    }
    both = _grant(root, helper, [OWN, "https://helper.example/grpc"])
    assert _check(guard, sign_agent_card(helper, card, parent_credential=both)).allowed is True

    one = _grant(root, helper, OWN)
    decision = _check(guard, _sign_as_is(helper, card, parent_credential=one))
    assert (decision.allowed, decision.reason) == (False, "untrusted issuer")
    with pytest.raises(ValueError, match=r"additionalInterfaces\[1\]\.url is .*grant"):
        sign_agent_card(helper, card, parent_credential=one)

    # A delegate may always name its own did:web address.
    owner = _signer(did="did:web:helper.example")
    pins = {owner.did: owner.get_public_key_multikey(), root.did: root.get_public_key_multikey()}
    guard = _card_guard(trust={"roots": [root.did], "keys": pins})
    one = _grant(root, owner, OWN)
    assert _check(guard, sign_agent_card(owner, card, parent_credential=one)).allowed is True


def test_a_grant_may_name_an_address_that_is_not_https() -> None:
    """A member of the card's own may hold a WebSocket address when the grant
    names it. Left out of the grant, it is outside the grant."""
    from vouch.integrations.a2a import sign_agent_card

    root, helper = _signer(), _signer()
    guard = _card_guard(trust={"roots": [root.did]})
    socket = "wss://helper.example/ws"
    card = {"name": "helper", "url": OWN, "websocket": socket}
    both = _grant(root, helper, [OWN, socket])
    assert _check(guard, sign_agent_card(helper, card, parent_credential=both)).allowed is True

    one = _grant(root, helper, OWN)
    decision = _check(guard, _sign_as_is(helper, card, parent_credential=one))
    assert (decision.reason, decision.detail) == ("untrusted issuer", ANOTHERS)
    with pytest.raises(ValueError, match="its websocket is .*outside the grant"):
        sign_agent_card(helper, card, parent_credential=one)


def test_every_grant_of_a_chain_must_cover_the_address() -> None:
    root, middle, helper = _signer(), _signer(), _signer()
    guard = _card_guard(trust={"roots": [root.did]})
    second = "https://helper.example/grpc"
    first = _grant(root, middle, [OWN, second])
    narrow = middle.sign(
        intent={
            "action": "operate",
            "target": OWN,
            "resource": "a2a:agent-card",
            "delegatee": helper.did,
        },
        parent_credential=first,
    )
    card = {"name": "helper", "url": OWN, "additionalInterfaces": [{"url": second}]}
    decision = _check(guard, _sign_as_is(helper, card, parent_credential=[first, narrow]))
    assert (decision.allowed, decision.reason) == (False, "untrusted issuer")
    card["additionalInterfaces"] = [{"url": OWN}]
    assert _check(guard, _sign_as_is(helper, card, parent_credential=[first, narrow])).allowed


# ---------------------------------------------------------------------------
# Agent cards: every address reads one way
# ---------------------------------------------------------------------------

NOT_PLAIN = [
    "https://agents.acme.com\\@helper.example/",
    "https://helper.example\\@agents.acme.com/",
    "https://agents.acme.com@helper.example/",
    "https://agents.acme.com:443@helper.example/",
    "https://user:pass@helper.example/",
    "https://@helper.example/",
    "https://helper.example?v=1",
    "https://helper.example?@agents.acme.com/",
    "https://helper.example#@agents.acme.com/",
    "https://helper.example/a2a#main",
    "https://helper.example;agents.acme.com/",
    "https://helper.example /",
    " https://helper.example/",
    "https://helper.example/ ",
    "https://helper.example/a b",
    "https://helper.example/\ta",
    "https://helper.example\n/",
    "ht\ttps://helper.example/",
    "https://helper.example/\x00",
    "https://helper.example/\x7f",
    "https://helper.example/\u200b",
    "https://helper.example/a\\..\\b",
    "https:helper.example/",
    "https:/helper.example/",
    "https:///helper.example/",
    "https:\\\\helper.example/",
    "//helper.example/",
    "helper.example/a2a",
    "helper.example:443",
    "/a2a",
    "http://helper.example/",
    "ws://helper.example/",
    "ftp://helper.example/",
    "javascript:alert(1)",
    "https://",
    "https://?helper.example",
    "https://helper.example:/",
    "https://helper.example:0/",
    "https://helper.example:0443/",
    "https://helper.example:65536/",
    "https://helper.example:44a/",
    "https://helper%2eexample/",
    "https://helper..example/",
    "https://.helper.example/",
    "https://helper.example./",
    "https://h\u00e9lper.example/",
    "https://helper\u3002example/",
    "https://\uff48elper.example/",
    "https://helper.example,agents.acme.com/",
    "https://127.1/",
    "https://0x7f.0.0.1/",
    "https://2130706433/",
    "https://010.0.0.1/",
    "https://10.0.0.256/",
    "https://[::1%25lo]/",
    "https://[not-an-address]/",
    "https://[::1/",
    "http://localhost.example/",
    "http://127.0.0.1.example/",
    "http://127.1:4000/",
    "http://localhost@helper.example/",
    "localhost",
    "localhost/a2a",
    "local\u212aost:4001",
    "http\u017f://helper.example/",
    5,
    True,
    ["https://helper.example/"],
    {"href": "https://helper.example/"},
]


@pytest.mark.parametrize("address", NOT_PLAIN, ids=ascii)
@pytest.mark.parametrize("place", ["url", "additionalInterfaces", "supportedInterfaces"])
def test_an_address_that_reads_two_ways_is_refused(address: Any, place: str) -> None:
    from vouch.integrations.a2a import sign_agent_card

    card: Dict[str, Any] = {"name": "helper", "url": OWN}
    card[place] = address if place == "url" else [{"url": OWN}, {"url": address}]
    where = "url" if place == "url" else f"{place}[1].url"

    owner = _signer(did="did:web:helper.example")
    listed = _card_guard(trust={"keys": {owner.did: owner.get_public_key_multikey()}})
    card_as_sent = _sign_as_is(owner, card)
    for guard in (_card_guard(owner), listed):
        decision = _check(guard, card_as_sent)
        assert (decision.allowed, decision.reason) == (False, "credential not readable")
        assert decision.detail == "an address in the card is not a plain https address"
    for signer in (owner, _signer()):
        with pytest.raises(ValueError) as refused:
            sign_agent_card(signer, card)
        assert f"its {where} is" in str(refused.value)


@pytest.mark.parametrize(
    "interfaces",
    [
        "https://helper.example/",
        {"url": OWN},
        [OWN],
        [{}],
        [{"url": ""}],
        [{"url": None}],
        [{"protocolBinding": "JSONRPC"}],
        [None],
        [[{"url": OWN}]],
    ],
    ids=str,
)
@pytest.mark.parametrize("name", ["supportedInterfaces", "additional_interfaces"])
def test_a_list_of_interfaces_that_cannot_be_read_is_refused(name: str, interfaces: Any) -> None:
    from vouch.integrations.a2a import sign_agent_card

    owner = _signer(did="did:web:helper.example")
    card = {"name": "helper", "url": OWN, name: interfaces}
    listed = _card_guard(trust={"keys": {owner.did: owner.get_public_key_multikey()}})
    assert _check(listed, _sign_as_is(owner, card)).reason == "credential not readable"
    with pytest.raises(ValueError, match=name) as refused:
        sign_agent_card(owner, card)
    if not isinstance(interfaces, list):
        kind = "an object" if isinstance(interfaces, dict) else "text"
        said = f"its {name} is {kind}. It must be a list of interfaces, each with a url"
        assert said in str(refused.value)


@pytest.mark.parametrize(
    "address",
    [
        "https://helper.example",
        "https://helper.example/",
        "https://helper.example/a2a?tenant=a@b",
        "https://helper.example/@billing/v1",
        "https://helper.example:443/a2a",
        "https://helper.example/%7Ebilling",
        "HTTPS://Helper.Example/a2a",
        "https://helper.example/a2a/{tenant}",
        # A did:web with no path speaks for the whole host, whatever the path.
        "https://helper.example/files%25x",
        "https://helper.example/a%5Cb",
        "https://helper.example/..%2F..",
        "https://helper.example/a;b/%00",
    ],
)
def test_plain_addresses_of_the_signer_are_accepted(address: str) -> None:
    from vouch.integrations.a2a import sign_agent_card

    owner = _signer(did="did:web:helper.example")
    guard = _card_guard(owner)
    for card in (
        {"name": "helper", "url": address},
        {"name": "helper", "url": OWN, "additionalInterfaces": [{"url": address}]},
        {"name": "helper", "supportedInterfaces": [{"url": address}]},
    ):
        assert _check(guard, sign_agent_card(owner, card)).allowed is True, card


@pytest.mark.parametrize(
    "address",
    [
        "https://10.0.0.7:8443/a2a",
        "https://[2001:db8::7]:8443/a2a",
        "https://my_agent.internal/a2a",
        "https://xn--hlper-bsa.example/",
        "https://localhost:8443/",
    ],
)
def test_other_plain_hosts_work_for_a_listed_signer(address: str) -> None:
    from vouch.integrations.a2a import sign_agent_card

    signer = _signer()
    listed = _card_guard(trust={"issuers": [signer.did]})
    card = {"name": "helper", "url": address}
    assert _check(listed, sign_agent_card(signer, card)).allowed is True


@pytest.mark.parametrize(
    "path",
    [
        "../admin",
        "%2e%2e/admin",
        "..%2Fadmin",
        "..%5Cadmin",
        "..;/admin",
        "..%3Bx/admin",
        "..%20/admin",
        "%252e%252e/admin",
        "%EF%BC%8E%EF%BC%8E/admin",
        "%c0%ae%c0%ae/admin",
        "a%EF%BC%8F..%EF%BC%8Fadmin",
        "%00/admin",
        "..%3F/admin/a2a",
        "..%3F",
        "..%23/admin",
        "..%23",
        "%E2%88%95..%E2%88%95..%E2%88%95alice/x",
        "a%E2%81%84..%E2%81%84alice",
        "%E2%A7%B8..%E2%A7%B8alice",
        "a//b",
        "a@b",
        "a%40b",
        "a%2Fb",
        "a%3Ab",
        "a%25b",
        "a%00b",
        "a:b",
        "a,b",
        "caf%C3%A9",
        "...",
    ],
)
def test_a_path_that_may_leave_the_did_webs_own_is_not_covered(path: str) -> None:
    from vouch.guard._cards import ask, read_card

    tenant = _signer(did="did:web:agents.acme.com:users:mallory")
    card = {"name": "helper", "url": f"https://agents.acme.com/users/mallory/{path}"}
    decision = _check(_card_guard(tenant), _sign_as_is(tenant, card))
    assert (decision.allowed, decision.reason) == (False, "untrusted issuer")
    # A did:web that names the path piece itself is held to the same rule.
    first = path.split("/")[0].replace("%", "%25")
    itself = {
        "issuer": f"did:web:agents.acme.com:users:mallory:{first}",
        "intent": {"cardDigest": read_card(card)["digest"]},
    }
    nobody = {"issuers": [], "keys": [], "roots": [], "delegatesAccepted": False}
    refusal = ask("cardRefusal", card, passport=itself, trust=nobody)["refusal"]
    assert refusal["reason"] == "untrusted issuer"


@pytest.mark.parametrize(
    "path",
    [
        "",
        "/",
        "/v1",
        "/v1.2/a_b~c-d",
        "/%7Eteam/a2a",
        "/bi%6c%6Cing",
        "/a2a?next=../alice",
        "/A2A/Json",
    ],
)
def test_a_did_web_with_a_path_covers_plain_names_under_it(path: str) -> None:
    from vouch.integrations.a2a import sign_agent_card

    tenant = _signer(did="did:web:agents.acme.com:users:mallory")
    card = {"name": "helper", "url": f"https://agents.acme.com/users/mallory{path}"}
    assert _check(_card_guard(tenant), sign_agent_card(tenant, card)).allowed is True
    # Another tenant's path, and the folder above, are not its own.
    for other in ("users/alice", "users", "users/mallory2", "Users/mallory"):
        card = {"name": "helper", "url": f"https://agents.acme.com/{other}{path}"}
        decision = _check(_card_guard(tenant), _sign_as_is(tenant, card))
        assert (decision.allowed, decision.reason) == (False, "untrusted issuer")


# ---------------------------------------------------------------------------
# Agent cards: an interface's tenant is one plain name
# ---------------------------------------------------------------------------

TENANT_URL = "https://agents.acme.com/users/mallory"

NOT_ONE_NAME = [
    "../alice",
    "..",
    "..%2Falice",
    "%2e%2e/alice",
    "/users/alice",
    "..\\alice",
    "a/../../alice",
    ".",
    "...",
    "..;x",
    "a;b",
    "a?b",
    "a#b",
    "a b",
    " t1",
    "t1\n",
    "t1\x00",
    "caf\u00e9",
    "\uff0e\uff0e",
    "a\u2215b",
    "http:victim.example",
    "victim.example:443",
    "acme:prod",
    "a@b.example",
    "user@victim.example",
    5,
    True,
    ["t1"],
    {"id": "t1"},
]


@pytest.mark.parametrize("tenant", NOT_ONE_NAME, ids=ascii)
@pytest.mark.parametrize(
    "member", ["supportedInterfaces", "supported_interfaces", "additionalInterfaces"]
)
def test_a_tenant_that_is_not_one_plain_name_is_refused(member: str, tenant: Any) -> None:
    """A client writes the tenant into the path it calls, after the url."""
    from vouch.integrations.a2a import sign_agent_card

    owner = _signer(did="did:web:agents.acme.com:users:mallory")
    listed = _card_guard(trust={"keys": {owner.did: owner.get_public_key_multikey()}})
    entry = {"url": TENANT_URL, "protocolBinding": "HTTP+JSON", "tenant": tenant}
    card: Dict[str, Any] = {"name": "m", member: [{"url": TENANT_URL}, entry]}
    if member == "additionalInterfaces":
        card["url"] = TENANT_URL
    card_as_sent = _sign_as_is(owner, card)
    for guard in (_card_guard(owner), listed):
        decision = _check(guard, card_as_sent)
        assert (decision.allowed, decision.reason) == (False, "credential not readable")
        assert decision.detail == NOT_PLAIN_HTTPS
    for signer in (owner, _signer()):
        with pytest.raises(ValueError) as refused:
            sign_agent_card(signer, card)
        said = str(refused.value)
        assert f"its {member}[1].tenant is" in said and "one plain name" in said
    # The member in another case is the same member.
    entry["TENANT"] = entry.pop("tenant")
    assert _check(listed, _sign_as_is(owner, card)).reason == "credential not readable"


@pytest.mark.parametrize("tenant", ["t1", "T-1_x~y.z", "acme.prod", "a+b=c", "", None])
def test_a_plain_tenant_is_accepted(tenant: Any) -> None:
    from vouch.integrations.a2a import sign_agent_card

    owner = _signer(did="did:web:agents.acme.com:users:mallory")
    entry = {"url": TENANT_URL, "protocolBinding": "HTTP+JSON", "tenant": tenant}
    for card in (
        {"name": "m", "supportedInterfaces": [entry]},
        {"name": "m", "url": TENANT_URL, "additionalInterfaces": [entry]},
    ):
        assert _check(_card_guard(owner), sign_agent_card(owner, card)).allowed is True


def test_a_card_changed_after_signing_is_still_refused_as_changed() -> None:
    from vouch.guard.a2a import DETAIL_CARD_CHANGED
    from vouch.integrations.a2a import sign_agent_card

    owner = _signer(did="did:web:helper.example")
    signed = sign_agent_card(owner, {"name": "helper", "url": OWN})
    signed["additionalInterfaces"] = [{"url": OTHERS}]
    assert _check(_card_guard(owner), signed).detail == DETAIL_CARD_CHANGED


# ---------------------------------------------------------------------------
# OpenAI: a tool call names each argument once
# ---------------------------------------------------------------------------


def _tool_guard(signer: Signer) -> Guard:
    policy = Policy.from_dict(
        {
            "version": 1,
            "target": "openai:tool",
            "trust": {"keys": {signer.did: signer.get_public_key_multikey()}},
            "network": {"didResolution": False},
            "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
        },
        env={},
    )
    return Guard(policy, replay_store=MemoryReplayStore())


REPEATED = [
    '{"amount":1,"amount":1000}',
    '{"amount":1000,"amount":1000}',
    '{"amount":1,"\\u0061mount":1000}',
    '{"to":"bob","options":{"amount":1,"amount":1000}}',
    '{"items":[{"amount":1,"amount":1000}]}',
]


@pytest.mark.parametrize("arguments", REPEATED)
def test_an_argument_named_twice_refuses_the_tool_call(arguments: str) -> None:
    from vouch.guard import call_resource
    from vouch.guard.openai import check_tool_call
    from vouch.integrations.openai import sign_tool_call

    signer = _signer()
    guard = _tool_guard(signer)
    call = {"function": {"name": "pay", "arguments": arguments}}
    # Whatever the credential was signed for: the last value, the first one,
    # or the text itself.
    first = json.loads(arguments, object_pairs_hook=lambda pairs: dict(reversed(pairs)))
    for meant in (json.loads(arguments), first, {"_raw": arguments}):
        signed = signer.sign(action="pay", target="openai:tool", resource=call_resource(meant))
        for settings in ({}, {"resource": "pay"}, {"amount": "amount"}):
            decision = check_tool_call(guard, call, signed, **settings)
            assert (decision.allowed, decision.reason, decision.detail) == (
                False,
                "credential does not match request",
                "arguments cannot be canonicalized",
            )
    with pytest.raises(ValueError, match="name 'amount' twice"):
        sign_tool_call(call, signer=signer, publish=False)


def test_a_function_tool_does_not_run_a_call_that_names_an_argument_twice() -> None:
    from vouch.integrations.openai import sign_tools

    ran: List[str] = []

    class FunctionTool:
        name = "pay"

        async def on_invoke_tool(self, ctx: Any, text: str) -> str:
            ran.append(text)
            return "paid"

    tool = FunctionTool()
    tool.on_invoke_tool = tool.on_invoke_tool  # an attribute of the object, as in the SDK
    [signed] = sign_tools([tool], signer=_signer())
    answer = asyncio.run(signed.on_invoke_tool(None, '{"amount":1,"amount":1000}'))
    assert "did not run" in answer and "twice" in answer and ran == []
    assert asyncio.run(signed.on_invoke_tool(None, '{"amount":1}')) == "paid"
    assert ran == ['{"amount":1}']


NOT_JSON = [
    '{"a":1,"a":2,}',
    '{"amount":1,}',
    '{"city":"Par',
    "{'amount': 1}",
    "{amount: 1}",
    '{"amount":1} {"amount":1000}',
    "pay 5",
]


@pytest.mark.parametrize("arguments", NOT_JSON)
def test_arguments_that_are_not_json_refuse_the_tool_call(arguments: str) -> None:
    """A reader that mends such text may take other values from it."""
    from vouch.guard import call_resource
    from vouch.guard.openai import check_tool_call
    from vouch.integrations.openai import sign_tool_call, sign_tools

    signer = _signer()
    guard = _tool_guard(signer)
    call = {"function": {"name": "pay", "arguments": arguments}}
    for resource in (call_resource({"_raw": arguments}), "pay"):
        signed = signer.sign(action="pay", target="openai:tool", resource=resource)
        for settings in ({}, {"resource": "pay"}, {"amount": "amount"}):
            decision = check_tool_call(guard, call, signed, **settings)
            assert (decision.allowed, decision.reason, decision.detail) == (
                False,
                "credential does not match request",
                "arguments cannot be canonicalized",
            )
    with pytest.raises(ValueError, match="arguments are not JSON"):
        sign_tool_call(call, signer=signer, publish=False)

    ran: List[str] = []

    class FunctionTool:
        name = "pay"

        async def on_invoke_tool(self, ctx: Any, text: str) -> str:
            ran.append(text)
            return "paid"

    tool = FunctionTool()
    tool.on_invoke_tool = tool.on_invoke_tool
    [wrapped] = sign_tools([tool], signer=signer)
    answer = asyncio.run(wrapped.on_invoke_tool(None, arguments))
    assert "did not run" in answer and "not JSON" in answer and ran == []


DEEP = [
    "[" * 100000,
    '{"a":' * 100000,
    "[" * 65 + "]" * 65,
    '{"a":' * 65 + "1" + "}" * 65,
    '{"a":' + "[" * 64 + "]" * 64 + "}",
]


@pytest.mark.parametrize("arguments", DEEP, ids=lambda text: f"{text[:6]} x {len(text)}")
def test_arguments_nested_too_deeply_refuse_the_tool_call(arguments: str) -> None:
    from vouch.guard.openai import check_tool_call
    from vouch.integrations.openai import sign_tool_call

    signer = _signer()
    guard = _tool_guard(signer)
    call = {"function": {"name": "pay", "arguments": arguments}}
    for settings in ({}, {"resource": "pay"}, {"amount": "amount"}):
        signed = signer.sign(action="pay", target="openai:tool", resource="pay")
        decision = check_tool_call(guard, call, signed, **settings)
        assert (decision.allowed, decision.reason, decision.detail) == (
            False,
            "credential does not match request",
            "arguments cannot be canonicalized",
        )
    with pytest.raises(ValueError, match="nested more than 64 levels deep"):
        sign_tool_call(call, signer=signer, publish=False)


def test_a_function_tool_does_not_run_a_call_nested_too_deeply() -> None:
    from vouch.integrations.openai import sign_tools

    ran: List[str] = []

    class FunctionTool:
        name = "pay"

        async def on_invoke_tool(self, ctx: Any, text: str) -> str:
            ran.append(text)
            return "paid"

    tool = FunctionTool()
    tool.on_invoke_tool = tool.on_invoke_tool  # an attribute of the object, as in the SDK
    [signed] = sign_tools([tool], signer=_signer())
    for arguments in DEEP:
        answer = asyncio.run(signed.on_invoke_tool(None, arguments))
        assert "did not run" in answer and "nested more than 64 levels deep" in answer
    assert ran == []


def test_arguments_nested_64_levels_deep_keep_working() -> None:
    from vouch.guard.openai import check_tool_call
    from vouch.integrations.openai import sign_tool_call

    signer = _signer()
    arguments = '{"a":' + "[" * 63 + '"x"' + "]" * 63 + "}"
    call = {"function": {"name": "pay", "arguments": arguments}}
    signed = sign_tool_call(call, signer=signer, publish=False)
    assert check_tool_call(_tool_guard(signer), call, signed).allowed is True
    # Arguments handed over as an object nested too deeply to write out are
    # refused the same way.
    deep: Any = "x"
    for _ in range(5000):
        deep = [deep]
    call = {"function": {"name": "pay", "arguments": {"a": deep}}}
    with pytest.raises(ValueError, match="nested more than 64 levels deep"):
        sign_tool_call(call, signer=signer, publish=False)
    signed = signer.sign(action="pay", target="openai:tool", resource="pay")
    decision = check_tool_call(_tool_guard(signer), call, signed)
    assert (decision.allowed, decision.detail) == (False, "arguments cannot be canonicalized")


@pytest.mark.parametrize(
    "arguments",
    [
        '{"amount":1,"to":"bob"}',
        '{"a":{"x":1},"b":{"x":1}}',
        '{"items":[{"x":1},{"x":1}]}',
        "{}",
        "",
        None,
        {"amount": 1},
        "  ",
    ],
    ids=str,
)
def test_ordinary_tool_calls_keep_working(arguments: Any) -> None:
    from vouch.guard.openai import check_tool_call
    from vouch.integrations.openai import sign_tool_call

    signer = _signer()
    call = {"function": {"name": "pay", "arguments": arguments}}
    signed = sign_tool_call(call, signer=signer, publish=False)
    assert check_tool_call(_tool_guard(signer), call, signed).allowed is True


# ---------------------------------------------------------------------------
# HTTP: one Vouch-Credential header
# ---------------------------------------------------------------------------


def _http_guard(signer: Signer, **sections: Any) -> Guard:
    policy = Policy.from_dict(
        {
            "version": 1,
            "target": "api",
            "trust": {"keys": {signer.did: signer.get_public_key_multikey()}},
            "checks": {"revocation": False},
            "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
            **sections,
        },
        env={},
    )
    return Guard(policy, replay_store=MemoryReplayStore())


def _header_pairs(credential: str, other: str) -> List[List[Any]]:
    """Two credential headers, in every order and spelling a client may send."""
    half = len(credential) // 2
    cut = credential.index(",", half)
    return [
        [("Vouch-Credential", credential), ("Vouch-Credential", other)],
        [("Vouch-Credential", other), ("Vouch-Credential", credential)],
        [("Vouch-Credential", credential), ("Vouch-Credential", credential)],
        [("Vouch-Credential", credential), ("vouch-credential", other)],
        [("Vouch-Credential", credential), ("Vouch-Credential", "")],
        [("Vouch-Credential", ""), ("Vouch-Credential", credential)],
        [("Vouch-Credential", ""), ("Vouch-Credential", "")],
        # The two halves of one credential, then another.
        [
            ("Vouch-Credential", credential[:cut]),
            ("Vouch-Credential", credential[cut + 1 :]),
            ("Vouch-Credential", other),
        ],
    ]


def _halves(credential: str) -> List[Any]:
    """One credential cut at a comma between two of its members, sent as two
    header lines. Joined as every web server joins them, it is the credential
    that was signed."""
    cut = credential.index(",", len(credential) // 2)
    return [("Vouch-Credential", credential[:cut]), ("Vouch-Credential", credential[cut + 1 :])]


def test_a_route_refuses_two_credential_headers(caplog: pytest.LogCaptureFixture) -> None:
    pytest.importorskip("fastapi")
    from fastapi import Depends, FastAPI
    from fastapi.testclient import TestClient

    from vouch.guard.fastapi import RouteGuard

    signer = _signer()
    route_guard = RouteGuard(_http_guard(signer))
    app = FastAPI()

    @app.post("/charge")
    async def charge(passport: Any = Depends(route_guard())):  # noqa: B008
        return {"agent": passport.issuer}

    client = TestClient(app)
    body = b'{"amount":5}'
    resource = http_resource("POST", "http://testserver/charge", body)

    def signed() -> str:
        return json.dumps(signer.sign(action="charge", target="api", resource=resource))

    for pairs in _header_pairs(signed(), signed()):
        caplog.clear()
        # At DEBUG the guard says every refusal in full, so each request shows
        # its own line (at INFO, the same refusal is counted after five).
        with caplog.at_level("DEBUG", logger="vouch.guard"):
            answer = client.post("/charge", content=body, headers=pairs)
        assert answer.status_code == 401, pairs
        assert answer.json()["detail"] == {
            "error": "refused",
            "reason": "credential not readable",
            "tool": "charge",
            "detail": "not valid JSON",
            "help": help_for("credential not readable", "not valid JSON"),
        }
        assert [r.getMessage()[:4] for r in caplog.records if r.name == "vouch.guard"] == ["DENY"]
    # One header is fine, and none is no credential, as before.
    one = [("Vouch-Credential", signed()), ("X-Other", "a"), ("X-Other", "b")]
    assert client.post("/charge", content=body, headers=one).status_code == 200
    # One credential over two lines reads as it does in TypeScript and WSGI.
    assert client.post("/charge", content=body, headers=_halves(signed())).status_code == 200
    none = client.post("/charge", content=body)
    assert (none.status_code, none.json()["detail"]["reason"]) == (401, "no credential")


def test_two_credential_headers_over_the_size_cap_are_too_large() -> None:
    pytest.importorskip("fastapi")
    from fastapi import Depends, FastAPI
    from fastapi.testclient import TestClient

    from vouch.guard.fastapi import RouteGuard

    signer = _signer()
    guard = _http_guard(signer, credential={"maxBytes": 4096})
    app = FastAPI()

    @app.get("/items")
    async def items(passport: Any = Depends(RouteGuard(guard)())):  # noqa: B008
        return {}

    pairs = [("Vouch-Credential", "x" * 3000), ("Vouch-Credential", "x" * 3000)]
    answer = TestClient(app).get("/items", headers=pairs)
    assert (answer.status_code, answer.json()["detail"]["detail"]) == (413, "credential too large")


def test_a_route_with_its_own_header_name_takes_it_once() -> None:
    pytest.importorskip("fastapi")
    from starlette.requests import Request

    from vouch.guard.fastapi import RouteGuard

    signer = _signer()
    route_guard = RouteGuard(_http_guard(signer), header="X-Agent-Credential")

    def ask(*values: str) -> Any:
        raw = [(b"host", b"testserver")]
        raw += [(b"x-agent-credential", value.encode()) for value in values]
        scope = {
            "type": "http",
            "method": "GET",
            "path": "/items",
            "raw_path": b"/items",
            "query_string": b"",
            "scheme": "http",
            "headers": raw,
            "server": ("testserver", 80),
            "path_params": {},
        }
        return asyncio.run(route_guard.check_request(Request(scope, _no_body), action="items"))

    def signed() -> str:
        resource = "GET http://testserver/items"
        return json.dumps(signer.sign(action="items", target="api", resource=resource))

    assert ask(signed()).allowed is True
    assert ask(signed(), signed()).reason == "credential not readable"


def test_the_example_server_takes_the_header_once(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("fastapi")
    import importlib.util
    from pathlib import Path

    from fastapi.testclient import TestClient

    signer = _signer()
    path = Path(__file__).resolve().parent.parent / "examples" / "fastapi_server.py"
    monkeypatch.setattr("sys.argv", [str(path), signer.get_public_key_jwk()])
    spec = importlib.util.spec_from_file_location("example_fastapi_server", path)
    server = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(server)
    client = TestClient(server.app)

    def signed() -> Any:
        credential = signer.sign(action="read", target="inbox", resource="https://example.com/a")
        return ("Vouch-Credential", json.dumps(credential))

    assert client.post("/api/resource", headers=[signed(), signed()]).status_code == 400
    assert client.post("/api/resource").status_code == 400
    answer = client.post("/api/resource", headers=[signed()])
    assert (answer.status_code, answer.json()["agent"]) == (200, signer.did)


def test_two_live_pass_headers_count_as_none() -> None:
    """As in TypeScript, where a request joins them into one text."""
    pytest.importorskip("fastapi")
    from starlette.requests import Request

    from vouch.guard import Decision
    from vouch.guard.fastapi import RouteGuard

    guard = _http_guard(_signer())
    seen: List[Any] = []

    async def acheck(credential: Any, call: Any) -> Any:
        seen.append(call.live_pass)
        return Decision(False, "no credential")

    guard.acheck = acheck  # type: ignore[method-assign]
    for count in (0, 1, 2):
        headers = [(b"host", b"testserver"), *[(b"vouch-live-pass", b'{"n":1}')] * count]
        scope = {
            "type": "http",
            "method": "GET",
            "path": "/items",
            "raw_path": b"/items",
            "query_string": b"",
            "scheme": "http",
            "headers": headers,
            "server": ("testserver", 80),
            "path_params": {},
        }
        asyncio.run(RouteGuard(guard).check_request(Request(scope, _no_body), action="items"))
    assert seen == [None, {"n": 1}, None]


GRAPHQL = "https://api.acme.example/v1/graphql"


class _Headers:
    """Headers as a web framework hands them over: ``items`` gives every line,
    a name gives the first one."""

    def __init__(self, pairs: List[Any]) -> None:
        self._pairs = list(pairs)

    def items(self) -> List[Any]:
        return list(self._pairs)

    def keys(self) -> List[str]:
        return [name for name, _ in self._pairs]

    def __iter__(self) -> Any:
        return iter(self.keys())

    def __getitem__(self, name: str) -> Any:
        return next(value for key, value in self._pairs if key.lower() == name.lower())


def test_the_hasura_webhook_refuses_two_credential_headers() -> None:
    from vouch.guard.hasura import HasuraWebhook

    signer = _signer()
    webhook = HasuraWebhook(_http_guard(signer), resource=GRAPHQL)

    def signed() -> str:
        return json.dumps(signer.sign(action="hasura.request", target="api", resource=GRAPHQL))

    refused = (False, {"error": "credential not readable"})
    for pairs in _header_pairs(signed(), signed()):
        assert webhook.authenticate(_Headers(pairs)) == refused, pairs
        assert webhook.authenticate(pairs) == refused, pairs
        assert asyncio.run(webhook.authenticate_async(_Headers(pairs))) == refused, pairs
    # A plain dict can name the header twice only in another case.
    both = {"Vouch-Credential": signed(), "vouch-credential": signed()}
    assert webhook.authenticate(both) == refused
    # A web server that joins the lines itself hands over one text. Two
    # credentials joined are no credential.
    for comma in (",", ", "):
        assert webhook.authenticate({"Vouch-Credential": signed() + comma + signed()}) == refused
        assert webhook.authenticate({"Vouch-Credential": signed() + comma}) == refused
        assert webhook.authenticate({"Vouch-Credential": comma + signed()}) == refused
    for headers in (
        {"Vouch-Credential": signed()},
        [("VOUCH-CREDENTIAL", signed()), ("X-Other", "a")],
        _Headers([("vouch-credential", signed()), ("X-Other", "a"), ("X-Other", "b")]),
        _halves(signed()),
        _Headers(_halves(signed())),
    ):
        assert webhook.authenticate(headers)[0] is True


def test_the_hasura_webhook_reads_a_starlette_request() -> None:
    pytest.importorskip("starlette")
    from starlette.datastructures import Headers

    from vouch.guard.hasura import HasuraWebhook

    signer = _signer()
    webhook = HasuraWebhook(_http_guard(signer), resource=GRAPHQL)

    def signed() -> bytes:
        credential = signer.sign(action="hasura.request", target="api", resource=GRAPHQL)
        return json.dumps(credential).encode()

    one = Headers(raw=[(b"vouch-credential", signed())])
    two = Headers(raw=[(b"vouch-credential", signed()), (b"vouch-credential", signed())])
    assert webhook.authenticate(one)[0] is True
    assert webhook.authenticate(two) == (False, {"error": "credential not readable"})


# ---------------------------------------------------------------------------
# A DID revocation list names each member once
# ---------------------------------------------------------------------------

LISTED = "did:web:example.com:agent1"
RECORD = f'"did":"{LISTED}","revoked_at":1700000000,"reason":"left"'

REPEATED_LISTS = [
    '{"revocations":[{%s}],"revocations":[]}' % RECORD,
    '{"revocations":[],"revocations":[{%s}]}' % RECORD,
    '{"revocations":[{%s}],"\\u0072evocations":[]}' % RECORD,
    '{"revocations":[{%s,"did":"did:web:example.com:agent2"}]}' % RECORD,
    '{"updated_at":1,"updated_at":2,"revocations":[{%s}]}' % RECORD,
    '{"revocations":[{%s}],"extra":{"a":1,"a":1}}' % RECORD,
]


def _store(text: str) -> Any:
    from vouch.status.registry import HTTPRevocationStore

    return HTTPRevocationStore(transport=lambda url, timeout, limit: text.encode("utf-8"))


@pytest.mark.parametrize("text", REPEATED_LISTS)
def test_a_revocation_list_that_names_a_member_twice_is_refused(text: str) -> None:
    from vouch.status.registry import RevocationUnavailable

    store = _store(text)
    for did in (LISTED, "did:web:example.com:agent9"):
        with pytest.raises(RevocationUnavailable, match="malformed"):
            asyncio.run(store.is_revoked(did))


@pytest.mark.parametrize("text", REPEATED_LISTS)
def test_a_guard_refuses_a_call_when_the_list_names_a_member_twice(text: str) -> None:
    from vouch.guard import Call
    from vouch.status.registry import RevocationRegistry

    signer = _signer(did=LISTED)
    policy = _http_guard(signer).policy
    guard = Guard(
        policy,
        replay_store=MemoryReplayStore(),
        revocation_registry=RevocationRegistry(_store(text)),
    )
    credential = signer.sign(action="read", target="api", resource="r")
    decision = guard.check(credential, Call("read", "r"))
    assert (decision.allowed, decision.reason) == (False, "revocation status unavailable")


NOT_JSON_NUMBERS = [
    '{"updated_at":NaN,"revocations":[{%s}]}' % RECORD,
    '{"updated_at":Infinity,"revocations":[]}',
    '{"revocations":[],"extra":[-Infinity]}',
    '{"revocations":[{%s,"note":NaN}]}' % RECORD,
    '{"revocations":[{"did":"%s","revoked_at":NaN,"reason":"left"}]}' % LISTED,
    # A number longer than every reader holds, on every Python version.
    '{"revocations":[{"did":"%s","revoked_at":%s,"reason":"left"}]}' % (LISTED, "1" * 5000),
]


@pytest.mark.parametrize("text", NOT_JSON_NUMBERS)
def test_a_revocation_list_that_holds_nan_or_infinity_is_refused(text: str) -> None:
    from vouch.guard import Call
    from vouch.status.registry import RevocationRegistry, RevocationUnavailable

    store = _store(text)
    for did in (LISTED, "did:web:example.com:agent9"):
        with pytest.raises(RevocationUnavailable, match="malformed"):
            asyncio.run(store.is_revoked(did))
    for did in (LISTED, "did:web:example.com:agent9"):
        signer = _signer(did=did)
        guard = Guard(
            _http_guard(signer).policy,
            replay_store=MemoryReplayStore(),
            revocation_registry=RevocationRegistry(_store(text)),
        )
        credential = signer.sign(action="read", target="api", resource="r")
        decision = guard.check(credential, Call("read", "r"))
        assert (decision.allowed, decision.reason) == (False, "revocation status unavailable")


def test_an_ordinary_revocation_list_keeps_working() -> None:
    other = RECORD.replace("agent1", "agent2")
    store = _store('{"updated_at":1,"revocations":[{%s},{%s}]}' % (RECORD, other))
    assert asyncio.run(store.is_revoked(LISTED)) is True
    assert asyncio.run(store.is_revoked("did:web:example.com:agent9")) is False
    # The same agent may be on the list twice: each entry is its own object.
    assert asyncio.run(_store('{"revocations":[{%s},{%s}]}' % (RECORD, RECORD)).is_revoked(LISTED))
