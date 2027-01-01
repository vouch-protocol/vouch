"""
Generate the vectors for the credential on an A2A Agent Card.

    PYTHONPATH=. python test-vectors/agent-card/generate.py [--check]

Every answer comes from ``vouch/guard/a2a.py``. An answer written here by hand is
one Python does not give yet: the case then says ``notYet``, and that goes away
by itself when Python gives it and this script runs again.
"""

import base64
import copy
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "guard-late"))

from extras_kit import decide, guard as kit, refused_soon, write  # noqa: E402

COMPANY, AGENT, HELPER = kit.Party(1), kit.Party(2), kit.Party(3)
#: Agents at a domain: the owner of a host, and of a path on it.
OWNER = kit.Party(5, "did:web:agents.acme.example")
TEAM = kit.Party(6, "did:web:agents.acme.example:team")
PORT = kit.Party(8, "did:web:agents.acme.example%3A8443")
GRPC = kit.Party(10, "did:web:grpc.acme.example")
GRPC_PORT = kit.Party(11, "did:web:grpc.acme.example%3A50051")

RULES = [
    {"did": "*", "allow": [{"action": "operate", "target": "*", "resource": "a2a:agent-card"}]}
]
ANYBODY = {"allowAnyIssuer": True}
OWN = "https://agents.acme.example/a2a"
OTHERS = "https://other.example/a2a"
LISTED = {"issuers": [AGENT.did]}


# ---------------------------------------------------------------------------
# What Python answers
# ---------------------------------------------------------------------------


def checked(case: Dict[str, Any]) -> Dict[str, Any]:
    """The guard's whole decision on a card."""
    from vouch.guard.a2a import check_agent_card

    def ask(made: Any, _host: Any) -> Any:
        return check_agent_card(made, json.loads(case["card"]), single_use=case["singleUse"])

    return decide(case, ask)


def read(card: Dict[str, Any]) -> Dict[str, Any]:
    """What the credential on ``card`` must name: its target and its digest."""
    from vouch.guard._cards import read_card

    seen = read_card(card)
    return {"target": seen["target"], "digest": seen["digest"]}


# ---------------------------------------------------------------------------
# The cases
# ---------------------------------------------------------------------------


def intent_for(card: Dict[str, Any], **changes: Any) -> Dict[str, Any]:
    """What a credential on ``card`` says. A member given as ``...`` is left out."""
    seen = read(card)
    wants = {
        "action": "operate",
        "target": seen["target"],
        "resource": "a2a:agent-card",
        "cardDigest": seen["digest"],
        **changes,
    }
    return {name: value for name, value in wants.items() if value is not ...}


def on(card: Dict[str, Any], who: Any, wants: Optional[Dict[str, Any]] = None, **more: Any) -> str:
    """The text of ``card`` with a credential that ``who`` signed."""
    signed = kit.credential(
        who, wants or intent_for(card), seconds=more.pop("seconds", 86400), **more
    )
    return kit.compact({**card, "vouchCredential": signed})


CARD = {"name": "Billing agent", "url": OWN, "version": "1.0.0"}

#: The A2A extension a card declares to hold its credential in there.
EXTENSION = "https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md"


def declaring(card: Dict[str, Any], **more: Any) -> Dict[str, Any]:
    """``card`` as it is before it is signed, when it declares the extension
    next to another one. ``more`` goes in the declaration. A member given as
    ``...`` is left out."""
    ours = {"uri": EXTENSION, "params": {}, **more}
    ours = {name: value for name, value in ours.items() if value is not ...}
    others = {"uri": "https://ext.example.org/v1", "params": {"a": 1}}
    return {**card, "capabilities": {"streaming": True, "extensions": [others, ours]}}


def holding(card: Dict[str, Any], credential: Any, at: int = 1) -> Dict[str, Any]:
    """A copy of ``card`` with ``credential`` in the params of that extension."""
    out = copy.deepcopy(card)
    entry = out["capabilities"]["extensions"][at]
    entry["params"] = {**entry.get("params", {}), "vouchCredential": credential}
    return out


def held(card: Dict[str, Any]) -> Any:
    """The first credential on ``card``, wherever it is."""
    declared = card.get("capabilities")
    entries = declared.get("extensions") if isinstance(declared, dict) else None
    listed = entries if isinstance(entries, list) else []
    params = [entry.get("params") for entry in listed if isinstance(entry, dict)]
    places = [card] + [each for each in params if isinstance(each, dict)]
    return next((each["vouchCredential"] for each in places if each.get("vouchCredential")), None)


def adder(out: List[Dict[str, Any]]) -> Any:
    """What puts one case after the other in ``out``."""
    parties = {each.did: each.document() for each in (OWNER, TEAM, PORT, GRPC, GRPC_PORT)}

    def add(name: str, card: str, trust: Any = ANYBODY, *, soon: Any = None, **more: Any) -> None:
        """``soon``: the reason and the detail of a refusal that is to come."""
        issuer = held(json.loads(card)) or {}
        issuer = issuer.get("issuer") if isinstance(issuer, dict) else None
        policy = kit.policy(trust, rules=RULES, **more.pop("sections", {}))
        case: Dict[str, Any] = {
            "name": name,
            "policy": policy,
            "card": card,
            "singleUse": False,
            "now": kit.NOW,
            "can": ["documents", "statusLists"],
            "answers": {"documents": {issuer: parties[issuer]}} if issuer in parties else {},
            "store": "first",
            **more,
        }
        case.update(checked(case))
        if not case["asked"]:
            case["answers"] = {}
        out.append(refused_soon(case, *soon) if soon else case)

    return add


def grant(target: Any = OWN, **more: Any) -> Dict[str, Any]:
    wants = {
        "action": "operate",
        "target": target,
        "resource": "a2a:agent-card",
        "delegatee": AGENT.did,
    }
    return kit.credential(COMPANY, wants, seconds=30 * 86400, **more)


def places(*urls: str) -> List[Dict[str, Any]]:
    return [{"url": url, "protocolBinding": "JSONRPC"} for url in urls]


def cases() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    add = adder(out)

    # -- who signed it
    listed = LISTED
    add("signed by an issuer this server lists", on(CARD, AGENT), listed)
    add(
        "signed by an issuer whose key this server pins",
        on(CARD, OWNER),
        {"keys": {OWNER.did: OWNER.multikey}},
    )
    add("signed by a trusted root", on(CARD, COMPANY), {"roots": [COMPANY.did]})
    add("signed by the owner of its address", on(CARD, OWNER))
    add("signed by somebody else", on(CARD, AGENT))
    add("signed by somebody this server does not trust", on(CARD, HELPER), listed)
    add("no credential", kit.compact(CARD))
    add("a credential that is null", kit.compact({**CARD, "vouchCredential": None}))
    add("a credential that is a list", kit.compact({**CARD, "vouchCredential": []}))
    as_text = json.dumps(json.loads(on(CARD, AGENT))["vouchCredential"])
    add("a credential as text", kit.compact({**CARD, "vouchCredential": as_text}), listed)
    agent_revoked = kit.compact({"version": 1, "revoked": [{"did": AGENT.did}]})
    add(
        "signed by an agent this server revoked", on(CARD, AGENT), listed, revokedList=agent_revoked
    )

    # -- under a grant
    def acting(card: Dict[str, Any], given: Any) -> str:
        wants = intent_for(card)
        return on(card, AGENT, wants, subject=kit.under([given], wants))

    roots = {"roots": [COMPANY.did]}
    not_its_own = (
        "untrusted issuer",
        "an address in the card does not belong to the agent that signed it",
    )
    two = {
        **CARD,
        "additionalInterfaces": [{"url": OWN}, {"url": "https://agents.acme.example/grpc"}],
    }
    add("under a grant from a trusted root", acting(CARD, grant()), roots)
    add("under a grant for another address", acting(CARD, grant(OTHERS)), roots)
    add(
        "under a grant that names both addresses",
        acting(two, grant([OWN, two["additionalInterfaces"][1]["url"]])),
        roots,
    )
    add(
        "under a grant that names one address of two", acting(two, grant()), roots, soon=not_its_own
    )
    add(
        "under a grant from a root that is not trusted",
        acting(CARD, grant()),
        {"roots": [HELPER.did]},
    )
    add("a trusted root, and no grant", on(CARD, AGENT), roots)
    either = {**ANYBODY, **roots, "acceptDelegates": False}
    add("this server takes no grants", acting(CARD, grant()), either)

    # -- what was signed
    changed = json.loads(on(CARD, AGENT))
    for name, edit in (
        ("a member was changed", {"version": "2.0.0"}),
        ("a member was added", {"note": "x"}),
        ("its name was taken out", {"name": ...}),
    ):
        edited = {k: v for k, v in {**changed, **edit}.items() if v is not ...}
        add(f"after it was signed, {name}", kit.compact(edited), listed)
    turned = kit.compact(dict(reversed(list(changed.items()))))
    add("the order of its members does not count", turned, listed)
    moved = {**CARD, "url": OTHERS, "vouchCredential": changed["vouchCredential"]}
    add("the credential of a card with another address", kit.compact(moved), listed)
    same_address = {**CARD, "name": "Another agent", "vouchCredential": changed["vouchCredential"]}
    add("the credential of another card with this address", kit.compact(same_address), listed)
    for name, wrong in (
        ("no digest", {"cardDigest": ...}),
        ("a digest in capital letters", {"cardDigest": read(CARD)["digest"].upper()}),
        ("a digest that is a number", {"cardDigest": 7}),
        ("another action", {"action": "read"}),
        ("another resource", {"resource": "agent-card"}),
        ("another target", {"target": OTHERS}),
        ("an address with a slash more", {"target": OWN + "/"}),
        ("a grant", {"delegatee": HELPER.did}),
    ):
        add(f"it is signed for {name}", on(CARD, AGENT, intent_for(CARD, **wrong)), listed)

    # -- how long it lasts, and how often it counts
    single = {"singleUse": True}
    add("a card counts again and again", on(CARD, AGENT), listed, store="used")
    add("a card that lasts 30 days", on(CARD, AGENT, seconds=30 * 86400), listed)
    add("a card that lasts longer", on(CARD, AGENT, seconds=30 * 86400 + 1), listed)
    add("a card that has ended", on(CARD, AGENT, start=-7200, seconds=3600), listed)
    add("for one use", on(CARD, AGENT, seconds=300), listed, **single)
    add("for one use, used before", on(CARD, AGENT, seconds=300), listed, store="used", **single)
    add(
        "for one use, and the store does not answer",
        on(CARD, AGENT, seconds=300),
        listed,
        store="error",
        freeNote=True,
        **single,
    )
    add("for one use, and it lasts a day", on(CARD, AGENT), listed, **single)
    late = kit.compact(
        {
            **CARD,
            "note": "x",
            "vouchCredential": json.loads(on(CARD, AGENT, seconds=300))["vouchCredential"],
        }
    )
    add("a changed card is not used up", late, listed, **single)

    # -- where a card says its address
    new = {"name": "Billing agent", "supportedInterfaces": places(OWN, OWN + "/grpc")}
    add("a card of A2A 1.0", on(new, OWNER))
    add(
        "a card of A2A 1.0, as Python programs write it",
        on({"name": "x", "supported_interfaces": places(OWN)}, OWNER),
    )
    add("a card for old and new callers", on({**CARD, **new}, OWNER))
    add(
        "a card with more addresses",
        on({**CARD, "additionalInterfaces": places(OWN + "/grpc")}, OWNER),
    )
    add("empty members", on({**CARD, "iconUrl": None, "additionalInterfaces": None}, OWNER))
    nameless = {"name": "Billing agent"}
    add(
        "a card with a name and no address, from an issuer this server lists",
        on(nameless, AGENT),
        listed,
    )
    add("a card with a name and no address", on(nameless, OWNER))
    add("a card with no name and no address", on({"version": "1"}, AGENT), listed)

    #: A card as the A2A specification shows it. Nobody calls the agent at any
    #: address of another host in it.
    honest = {
        "protocolVersion": "0.3.0",
        "name": "Billing agent",
        "description": "Sends invoices. See https://docs.example.net for more.",
        "url": OWN,
        "preferredTransport": "JSONRPC",
        "additionalInterfaces": [{"url": OWN, "transport": "JSONRPC"}],
        "provider": {"organization": "Acme", "url": "https://www.acme-group.example"},
        "iconUrl": "https://cdn.example.net/icon.png",
        "documentationUrl": "https://docs.example.net/billing",
        "version": "1.2.0",
        "capabilities": {"extensions": [{"uri": "https://ext.example.org/v1", "required": False}]},
        "securitySchemes": {
            "login": {
                "type": "openIdConnect",
                "openIdConnectUrl": "https://login.example.net/.well-known/openid-configuration",
            },
            "oauth": {
                "type": "oauth2",
                "flows": {
                    "clientCredentials": {
                        "tokenUrl": "https://login.example.net/token",
                        "scopes": {},
                    }
                },
            },
        },
        "security": [{"login": ["openid"]}],
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [
            {
                "id": "send",
                "name": "Send",
                "description": "Sends one.",
                "tags": ["invoice"],
                "examples": ["https://docs.example.net/one"],
            }
        ],
        "signatures": [
            {
                "protected": "eyJhbGciOiJFUzI1NiJ9",
                "signature": "QFdk",
                "header": {"jku": "https://keys.example.net/jwks.json"},
            }
        ],
    }
    add("a whole card, with links to others", on(honest, OWNER))
    for member in (
        "provider",
        "iconUrl",
        "documentationUrl",
        "capabilities",
        "securitySchemes",
        "skills",
        "signatures",
    ):
        add(f"a link to others in {member}", on({**CARD, member: honest[member]}, OWNER))

    # -- every address belongs to the one who signed it
    for name, more in (
        ("the first address of A2A 1.0", {"supportedInterfaces": places(OTHERS)}),
        ("the second address of A2A 1.0", {"supportedInterfaces": places(OWN, OTHERS)}),
        ("an address as Python programs write it", {"supported_interfaces": places(OTHERS)}),
        ("one of more addresses", {"additionalInterfaces": places(OWN, OTHERS)}),
        (
            "one of more addresses, as Python programs write it",
            {"additional_interfaces": places(OTHERS)},
        ),
        ("the address with its name in capital letters", {"URL": OTHERS}),
        ("an endpoint", {"endpoint": OTHERS}),
        ("a gateway", {"gateway": {"main": OTHERS}}),
        ("one of the mirrors", {"mirrors": [OWN, OTHERS]}),
        ("an address with no scheme", {"grpcEndpoint": "other.example:443"}),
        (
            "something in an interface",
            {"supportedInterfaces": [{"url": OWN, "fallback": "wss://other.example/"}]},
        ),
    ):
        add(f"somebody else's: {name}", on({**CARD, **more}, OWNER), soon=not_its_own)
        if name == "one of the mirrors":
            add(
                "one of the mirrors, its own too", on({**CARD, "mirrors": [OWN, OWN + "/2"]}, OWNER)
            )
    old = {**CARD, "url": OTHERS, "supportedInterfaces": places(OWN)}
    add("somebody else's: the address of A2A 0.3", on(old, OWNER))
    several = {**CARD, "additionalInterfaces": places("https://grpc.acme.example/")}
    add("a listed issuer may name several hosts", on(several, AGENT), listed)

    # -- whose address it is
    for name, who, url in (
        ("the host alone", OWNER, "https://agents.acme.example"),
        ("a slash after the host", OWNER, "https://agents.acme.example/"),
        ("a query", OWNER, "https://agents.acme.example/a2a?v=1"),
        ("the port that https has", OWNER, "https://agents.acme.example:443/a2a"),
        ("capital letters", OWNER, "HTTPS://Agents.Acme.Example/a2a"),
        ("an at sign in the path", OWNER, "https://agents.acme.example/@billing"),
        ("another port", OWNER, "https://agents.acme.example:8443/a2a"),
        ("its own port", PORT, "https://agents.acme.example:8443/a2a"),
        ("no port, for a DID with one", PORT, "https://agents.acme.example/a2a"),
        ("a host under its own", OWNER, "https://x.agents.acme.example/a2a"),
        ("the host over its own", OWNER, "https://acme.example/a2a"),
        ("a host that starts the same", OWNER, "https://agents.acme.example.net/a2a"),
        ("its own path", TEAM, "https://agents.acme.example/team"),
        ("something under its path", TEAM, "https://agents.acme.example/team/a2a"),
        ("its path with a slash", TEAM, "https://agents.acme.example/team/"),
        ("another path", TEAM, "https://agents.acme.example/other"),
        ("a path that starts the same", TEAM, "https://agents.acme.example/teams"),
        ("its host, and not its path", TEAM, "https://agents.acme.example/"),
        ("its path in capital letters", TEAM, "https://agents.acme.example/Team"),
        ("its path with an escape", TEAM, "https://agents.acme.example/%74eam"),
        ("a path that leads out of its own", TEAM, "https://agents.acme.example/team/../admin"),
        (
            "a path that leads out, with escapes",
            TEAM,
            "https://agents.acme.example/team/%2e%2e/admin",
        ),
        (
            "a path that leads out, with an escaped slash",
            TEAM,
            "https://agents.acme.example/team/..%2Fadmin",
        ),
    ):
        add(f"whose: {name}", on({**CARD, "url": url}, who))
    for name, path in (
        ("escaped twice", "%252e%252e/admin"),
        ("with a parameter", "..;/admin"),
        ("with an escaped backslash", "..%5Cadmin"),
    ):
        url = f"https://agents.acme.example/team/{path}"
        given = on({**CARD, "url": url}, TEAM)
        # For the card's own address the detail names the signer.
        add(f"whose: a path that leads out, {name}", given, soon=("untrusted issuer", TEAM.did))

    # -- an address that every program reads alike
    not_plain = ("credential not readable", "an address in the card is not a plain https address")
    local = {"name": "Hello agent", "url": "http://localhost:4000/a2a"}
    add("this computer, from an issuer this server lists", on(local, AGENT), listed)
    add(
        "this computer by its number, from an issuer this server lists",
        on({**local, "url": "http://127.0.0.1:4000/"}, AGENT),
        listed,
    )
    add("this computer, from anybody else", on(local, OWNER))
    for name, url in (
        ("a backslash and another host", "https://other.example\\@agents.acme.example/"),
        ("another host after a backslash", "https://agents.acme.example\\@other.example/"),
        ("a user name", "https://other.example@agents.acme.example/"),
        ("a user name and a password", "https://a:b@agents.acme.example/"),
        ("a space in front", " https://agents.acme.example/"),
        ("a space in the host", "https://agents.acme.example /"),
        ("a tab in the path", "https://agents.acme.example/\ta"),
        ("a new line in the host", "https://agents.acme.example\n/"),
        ("a letter that does not show", "https://agents.acme.example/\u200b"),
        ("a backslash in the path", "https://agents.acme.example/a\\..\\b"),
        ("one slash", "https:/agents.acme.example/"),
        ("a query right after the host", "https://agents.acme.example?v=1"),
        ("a hash", "https://agents.acme.example/#other.example"),
        ("no scheme", "agents.acme.example/a2a"),
        ("http", "http://agents.acme.example/a2a"),
        ("wss", "wss://agents.acme.example/a2a"),
        ("an empty port", "https://agents.acme.example:/"),
        ("port 0", "https://agents.acme.example:0/"),
        ("a port that is too large", "https://agents.acme.example:65536/"),
        ("an escape in the host", "https://agents%2eacme.example/"),
        ("a dot after the host", "https://agents.acme.example./"),
        ("an empty part in the host", "https://agents..acme.example/"),
        ("a letter in the host that is not ASCII", "https://ag\u00e9nts.acme.example/"),
        ("a wide letter in the host", "https://\uff41gents.acme.example/"),
        ("a short form of an IP address", "https://127.1/"),
    ):
        pinned = {"keys": {OWNER.did: OWNER.multikey}}
        add(f"not plain: {name}", on({**CARD, "url": url}, OWNER), pinned, soon=not_plain)
    second = {
        **CARD,
        "additionalInterfaces": places(OWN, "https://other.example\\@agents.acme.example/"),
    }
    add("not plain: the second address", on(second, OWNER), soon=not_plain)
    for name, more in (
        ("a list that is a text", {"supportedInterfaces": OWN}),
        ("an entry that is a text", {"supportedInterfaces": [OWN]}),
        ("an entry with no address", {"additionalInterfaces": [{"transport": "JSONRPC"}]}),
        ("an entry with an empty address", {"additionalInterfaces": [{"url": ""}]}),
        ("an address that is a number", {"additionalInterfaces": [{"url": 5}]}),
    ):
        add(f"not plain: {name}", on({**CARD, **more}, OWNER), soon=not_plain)
    return out


def extension_cases() -> List[Dict[str, Any]]:
    """A card that declares the A2A extension holds its credential there."""
    out: List[Dict[str, Any]] = []
    add = adder(out)
    page = declaring(CARD)

    def made(card: Dict[str, Any], who: Any = OWNER, seconds: int = 86400) -> Any:
        return kit.credential(who, intent_for(card), seconds=seconds)

    signed = made(page)
    good = holding(page, signed)

    def ext(name: str, card: Any, trust: Any = ANYBODY, **more: Any) -> None:
        text = card if isinstance(card, str) else kit.compact(card)
        add(f"extension: {name}", text, trust, **more)

    ext("the credential is in its params", good)
    ext("signed by an issuer this server lists", holding(page, made(page, AGENT)), LISTED)
    ext("signed by somebody else", holding(page, made(page, AGENT)))
    given = grant()
    wants = intent_for(page)
    under = kit.credential(AGENT, wants, seconds=86400, subject=kit.under([given], wants))
    ext("under a grant from a trusted root", holding(page, under), {"roots": [COMPANY.did]})
    ext("the credential as text", holding(page, json.dumps(made(page, AGENT))), LISTED)
    full = declaring({"name": "Billing agent", "supportedInterfaces": places(OWN, OWN + "/grpc")})
    ext("a card of A2A 1.0", holding(full, made(full)))
    more = declaring(CARD, params={"cryptosuites": ["eddsa-jcs-2022"]}, required=False)
    with_more = holding(more, made(more))
    ext("its params hold more", with_more)
    short = holding(page, made(page, seconds=300))
    ext("for one use", short, singleUse=True)
    ext("for one use, used before", short, store="used", singleUse=True)

    ext("no credential", page)
    ext("a credential that is null", holding(page, None))
    for name, params in (("no params", ...), ("params that are a list", [signed])):
        edited = copy.deepcopy(page)
        entry = edited["capabilities"]["extensions"][1]
        entry.pop("params") if params is ... else entry.update(params=params)
        ext(name, edited)
    ext("the credential is at the top", {**page, "vouchCredential": signed})
    ext("a credential in both places", {**good, "vouchCredential": signed})
    ext("null at the top, too", {**good, "vouchCredential": None})
    twice = copy.deepcopy(good)
    twice["capabilities"]["extensions"].append({"uri": EXTENSION})
    ext("declared twice", twice)
    twice = copy.deepcopy(good)
    twice["capabilities"]["extensions"].insert(
        0, copy.deepcopy(good["capabilities"]["extensions"][1])
    )
    ext("declared twice, with a credential in each", twice)
    ext("the credential is in the params of another", holding(page, signed, at=0))

    # Only the exact address counts. Any other one declares nothing, so the
    # credential belongs at the top, as before the extension.
    for name, uri in (
        ("in capital letters", EXTENSION.upper()),
        ("with a capital letter in the host", EXTENSION.replace("github", "GitHub")),
        ("with a slash more", EXTENSION + "/"),
        ("with a hash", EXTENSION + "#v1"),
        ("with http", EXTENSION.replace("https", "http")),
        ("with a space more", EXTENSION + " "),
    ):
        near = declaring(CARD, uri=uri)
        ext(f"its address {name}, and the credential in its params", holding(near, made(near)))
        ext(f"its address {name}, and the credential at the top", on(near, OWNER))
        edited = copy.deepcopy(good)
        edited["capabilities"]["extensions"][1]["uri"] = uri
        taken = edited["capabilities"]["extensions"][1]["params"].pop("vouchCredential")
        ext(f"its address changed after signing: {name}", {**edited, "vouchCredential": taken})
    for name, where in (
        ("a list that is an object", {"extensions": {"0": {"uri": EXTENSION}}}),
        ("a member in capital letters", {"Extensions": [{"uri": EXTENSION}]}),
        ("capabilities that are a list", [{"extensions": [{"uri": EXTENSION}]}]),
    ):
        ext(f"it is not declared: {name}", on({**CARD, "capabilities": where}, AGENT), LISTED)

    # -- a card with the extension, changed after it was signed
    def changed_to(name: str, edit: Any, card: Dict[str, Any] = good) -> None:
        edited = copy.deepcopy(card)
        edit(edited["capabilities"]["extensions"][1], edited)
        ext(f"changed after signing: {name}", edited)

    changed_to("another member of its params", lambda e, c: e["params"].update(a=1))
    changed_to(
        "a member of its params", lambda e, c: e["params"].update(cryptosuites=[]), with_more
    )
    changed_to(
        "a member of its params is gone", lambda e, c: e["params"].pop("cryptosuites"), with_more
    )
    changed_to("it is required now", lambda e, c: e.update(required=True))
    changed_to("a member that says false is left out", lambda e, c: e.pop("required"), with_more)
    changed_to("another extension", lambda e, c: c["capabilities"]["extensions"].pop(0))
    changed_to("the name of the card", lambda e, c: c.update(name="Another agent"))
    old_card = json.loads(on(CARD, OWNER))
    ext("the credential of the card without it", holding(page, old_card["vouchCredential"]))
    ext("its credential on the card without it", {**CARD, "vouchCredential": signed})
    theirs = declaring({**CARD, "name": "Another agent"})
    ext("the credential of another card", holding(page, made(theirs)))

    # -- A2A's own signatures: they come after the credential, which leaves
    #    them out, and the check does not read them
    one = {"protected": "eyJhbGciOiJFUzI1NiJ9", "signature": "QFdk"}
    far = {**one, "header": {"jku": "https://keys.example.net/jwks.json"}}
    for name, value in (
        ("added after signing", [one]),
        ("two of them", [one, far]),
        ("with an address of another host", [far]),
        ("none in the list", []),
    ):
        ext(f"signatures: {name}", {**good, "signatures": value})
    for name, value in (
        ("null", None),
        ("a text", "QFdk"),
        ("an object", one),
        ("a text in the list", ["QFdk"]),
        ("a list in the list", [[one]]),
        ("one with no protected", [{"signature": "QFdk"}]),
        ("one with a signature that is a number", [{**one, "signature": 7}]),
        ("one with a header that is a text", [{**one, "header": "x"}]),
        ("one with a member more", [one, {**one, "url": OTHERS}]),
    ):
        ext(f"signatures that are not A2A's: {name}", {**good, "signatures": value})
    for name, edit in (
        ("Signatures", {"Signatures": [one]}),
        ("signature", {"signature": [one]}),
        ("in the capabilities", {"capabilities": {**good["capabilities"], "signatures": [one]}}),
    ):
        ext(f"signatures in another place, after signing: {name}", {**good, **edit})
    deeper = {**page, "more": {"signatures": [one]}}
    ext("signatures in another place, before signing", holding(deeper, made(deeper)))
    # A card without the extension, as before: the credential covers them.
    ext("not declared, with signatures", on({**CARD, "signatures": [far]}, OWNER))
    ext("not declared, signatures added after signing", {**old_card, "signatures": [one]})
    ext("not declared, signatures that are not A2A's", on({**CARD, "signatures": "x"}, OWNER))
    return out


#: The two Agent Cards that A2A's own specification shows, of version 0.3.0 and
#: 1.0.0, as they are written there.
SAMPLES = json.loads((HERE / "a2a-samples.json").read_text(encoding="utf-8"))
#: The agent those cards are of.
SAMPLE = kit.Party(9, "did:web:georoute-agent.example.com")


def place_cases() -> List[Dict[str, Any]]:
    """A member is set aside under A2A's own name for it, in A2A's own place."""
    out: List[Dict[str, Any]] = []
    add = adder(out)
    one = {"protected": "eyJhbGciOiJFUzI1NiJ9", "signature": "QFdk"}
    far = [{**one, "header": {"url": OTHERS}}]
    skill = {"id": "send", "name": "Send", "description": "Sends one.", "tags": ["invoice"]}
    theirs = {"uri": "https://ext.example.org/v1"}

    # -- the name is not A2A's, or the place is not
    for name, more in (
        ("Signatures", {"Signatures": far}),
        ("SIGNATURES", {"SIGNATURES": far}),
        ("signatures in a member of its own", {"more": {"signatures": far}}),
        ("capabilities.Extensions", {"capabilities": {"Extensions": [{"uri": OTHERS}]}}),
        ("extensions at the top", {"extensions": [{"uri": OTHERS}]}),
        ("Capabilities.extensions", {"Capabilities": {"extensions": [{"uri": OTHERS}]}}),
        ("provider.endpoint", {"provider": {"organization": "Acme", "endpoint": OTHERS}}),
        ("provider.URL", {"provider": {"organization": "Acme", "URL": OTHERS}}),
        ("Provider.url", {"Provider": {"organization": "Acme", "url": OTHERS}}),
        ("provider in a member of its own", {"more": {"provider": {"url": OTHERS}}}),
        ("a provider that is a text", {"provider": OTHERS}),
        ("a list of providers", {"provider": [{"url": OTHERS}]}),
        ("IconUrl", {"IconUrl": OTHERS}),
        ("iconurl", {"iconurl": OTHERS}),
        ("icon-url", {"icon-url": OTHERS}),
        ("an icon that is an object", {"iconUrl": {"url": OTHERS}}),
        ("a list of documents", {"documentationUrl": [OTHERS]}),
        ("Description", {"Description": OTHERS}),
        ("a description that is an object", {"description": {"endpoint": OTHERS}}),
        ("a version that is a list", {"version": [OTHERS]}),
        ("examples at the top", {"examples": [OTHERS]}),
        ("tags at the top", {"tags": [OTHERS]}),
        ("Security", {"Security": [{"x": [OTHERS]}]}),
        ("security-schemes", {"security-schemes": {"a": {"tokenUrl": OTHERS}}}),
        ("vouch_credential", {"vouch_credential": {"url": OTHERS}}),
        ("VouchCredential", {"VouchCredential": {"url": OTHERS}}),
        ("an extension's endpoint", {"capabilities": {"extensions": [{**theirs, "url": OTHERS}]}}),
        ("Params in an extension", {"capabilities": {"extensions": [{"Params": {"a": OTHERS}}]}}),
        ("an extension that is a text", {"capabilities": {"extensions": [OTHERS]}}),
        ("an extension that is no list", {"capabilities": {"extensions": {"uri": OTHERS}}}),
        ("a member of the capabilities", {"capabilities": {"streaming": OTHERS}}),
        ("a skill's endpoint", {"skills": [{**skill, "endpoint": OTHERS}]}),
        ("a skill's Examples", {"skills": [{**skill, "Examples": [OTHERS]}]}),
        ("a skill's example that is an object", {"skills": [{"examples": [{"url": OTHERS}]}]}),
        ("a skill's version", {"skills": [{**skill, "version": OTHERS}]}),
        ("a skill that is a text", {"skills": [OTHERS]}),
    ):
        add(f"set aside only in its place: {name}", on({**CARD, **more}, OWNER))
    for name, more in (
        ("description", {"description": OTHERS}),
        ("signatures", {"signatures": far}),
        ("ProtocolBinding", {"ProtocolBinding": OTHERS}),
        ("a binding that is an object", {"protocolBinding": {"url": OTHERS}}),
        ("provider", {"provider": {"organization": "Acme", "url": OTHERS}}),
    ):
        card = {"name": "x", "supportedInterfaces": [{"url": OWN, **more}]}
        add(f"set aside only in its place: {name} in an interface", on(card, OWNER))
    lists = {"Signatures": far, "provider": {"endpoint": OTHERS}}
    add("set aside only in its place: a listed issuer may", on({**CARD, **lists}, AGENT), LISTED)

    # -- a host and a port, and names that end in url
    for name, more in (
        ("a host and a port in a text", {"note": "agents.acme.example:443 is ours"}),
        ("a user name before the host", {"note": "me@other.example:443"}),
        ("an IPv6 address and a port", {"note": "[2001:db8::7]:443"}),
        ("a host written as a number", {"note": "3221225991:443"}),
        ("a host written in hex", {"note": "0xc0000207:443"}),
        ("a gRPC name", {"note": "dns:other.example"}),
        ("wide letters", {"note": "\uff48ttps://other.example/"}),
        ("a letter that does not show", {"note": "other.exam\u00adple:443"}),
        ("healthUrl", {"healthUrl": "other.example"}),
        ("callback_uri", {"callback_uri": "other.example"}),
    ):
        add(f"an address: {name}", on({**CARD, **more}, OWNER))
    for name, more in (
        ("a time", {"note": "12:30"}),
        ("a ratio in a text", {"note": "1.5:1 is the ratio"}),
        ("a link inside a text", {"note": "Ask https://other.example/ for more."}),
        ("the name of a package", {"note": "com.acme.agent"}),
        ("an image with a tag", {"note": "registry.example/acme/agent:1.2"}),
        ("curl", {"curl": "see-readme"}),
        ("an empty healthUrl", {"healthUrl": ""}),
        ("a text in healthUrl", {"healthUrl": "set when the agent starts"}),
    ):
        add(f"no address: {name}", on({**CARD, **more}, OWNER))

    # -- a tenant is one plain name, for any signer
    def tenant(value: Any, member: str = "tenant") -> Dict[str, Any]:
        return {"name": "x", "supportedInterfaces": [{"url": OWN}, {"url": OWN, member: value}]}

    for value in ("t1", "T-1_x~y.z", "a+b=c", "", None):
        add(f"tenant: {json.dumps(value)}", on(tenant(value), OWNER))
    for value in (
        "../other",
        "..",
        ".",
        "%2e%2e",
        "a/b",
        "a\\b",
        "a;b",
        "a?b",
        "a#b",
        "a b",
        "a:b",
        "a@b",
        "caf\u00e9",
        OTHERS,
        7,
        True,
        ["t1"],
        {"id": "t1"},
    ):
        add(f"tenant: {json.dumps(value)}", on(tenant(value), AGENT), LISTED)
    add("tenant: under the name Tenant", on(tenant("../other", "Tenant"), AGENT), LISTED)
    old = {**CARD, "additional_interfaces": [{"url": OWN, "TENANT": "a/b"}]}
    add("tenant: in the interfaces of A2A 0.3", on(old, OWNER))
    add("tenant: outside of an interface it is any text", on({**CARD, "tenant": "a/b"}, OWNER))

    # -- the address of a gRPC interface may be a host and a port
    def speaks(url: str, **more: Any) -> Dict[str, Any]:
        interface = {"url": url, **(more or {"protocolBinding": "GRPC"})}
        return {"name": "Billing agent", "supportedInterfaces": [interface]}

    here = "grpc.acme.example:443"
    for name, card, who in (
        ("the port that https has", speaks(here), GRPC),
        ("its own port", speaks("grpc.acme.example:50051"), GRPC_PORT),
        ("capital letters", speaks("GRPC.Acme.Example:443"), GRPC),
        ("a plain https address", speaks("https://grpc.acme.example/"), GRPC),
        ("as A2A 0.3 writes it", speaks(here, transport="GRPC"), GRPC),
        ("as Python programs write it", speaks(here, protocol_binding="GRPC"), GRPC),
        (
            "the main address of A2A 0.3",
            {"name": "x", "url": here, "preferredTransport": "GRPC"},
            GRPC,
        ),
        ("another port", speaks("grpc.acme.example:50051"), GRPC),
        ("no port of its own, for a DID with one", speaks(here), GRPC_PORT),
        ("another host", speaks("other.example:443"), GRPC),
        ("a host under its own", speaks("x.grpc.acme.example:443"), GRPC),
        ("a DID with a path", speaks("agents.acme.example:443"), TEAM),
    ):
        add(f"grpc: {name}", on(card, who))
    add("grpc: this computer", on(speaks("localhost:50051"), AGENT), LISTED)
    add("grpc: an IPv6 address", on(speaks("[2001:db8::7]:50051"), AGENT), LISTED)
    add("grpc: another host, from a listed issuer", on(speaks("other.example:443"), AGENT), LISTED)
    for name, given in (
        ("under a grant", grant([here])),
        ("under a grant for another address", grant([OWN])),
    ):
        card = speaks(here)
        wants = intent_for(card)
        subject = kit.under([given], wants)
        signed = on(card, AGENT, wants, subject=subject)
        add(f"grpc: {name}", signed, {"roots": [COMPANY.did]})
    for name, url in (
        ("no port", "grpc.acme.example"),
        ("an empty port", "grpc.acme.example:"),
        ("port 0", "grpc.acme.example:0"),
        ("a port that starts with 0", "grpc.acme.example:0443"),
        ("a port that is too large", "grpc.acme.example:65536"),
        ("a port in letters", "grpc.acme.example:https"),
        ("a slash", "grpc.acme.example:443/"),
        ("a path", "grpc.acme.example:443/other"),
        ("a query", "grpc.acme.example:443?x=1"),
        ("a hash", "grpc.acme.example:443#other.example:443"),
        ("a user name", "me@grpc.acme.example:443"),
        ("a user name that looks like a host", "other.example:443@grpc.acme.example:443"),
        ("two addresses", "grpc.acme.example:443,other.example:443"),
        ("a gRPC name", "dns:grpc.acme.example:443"),
        ("a gRPC name with a server", "dns://other.example/grpc.acme.example:443"),
        ("a gRPC scheme", "grpc://grpc.acme.example:443"),
        ("http", "http://grpc.acme.example:443"),
        ("a scheme and a port", "https:443"),
        ("a socket", "unix:443"),
        ("a name of one part", "billing:443"),
        ("an IPv6 address without brackets", "2001:db8::7:443"),
        ("an IPv6 address and no port", "[2001:db8::7]"),
        ("a short form of an IP address", "127.1:443"),
        ("a dot after the host", "grpc.acme.example.:443"),
        ("a space in front", " grpc.acme.example:443"),
        ("a new line behind", "grpc.acme.example:443\n"),
        ("a backslash", "grpc.acme.example:443\\@other.example"),
        ("a letter that is not ASCII", "gr\u0440c.acme.example:443"),
        ("a letter that does not show", "grpc.acme\u200b.example:443"),
    ):
        add(f"grpc, not plain: {name}", on(speaks(url), AGENT), LISTED)
    for name, more in (
        ("JSONRPC", {"protocolBinding": "JSONRPC"}),
        ("grpc in small letters", {"protocolBinding": "grpc"}),
        ("a list", {"protocolBinding": ["GRPC"]}),
        ("nothing", {"protocolVersion": "1.0"}),
        ("two that differ", {"protocolBinding": "GRPC", "transport": "JSONRPC"}),
        ("under the name ProtocolBinding", {"ProtocolBinding": "GRPC"}),
    ):
        add(f"grpc, another binding: {name}", on(speaks(here, **more), AGENT), LISTED)

    # -- a DID with no path has the whole host, and one with a path only that path
    for name, path in (
        ("two dots", "a/../b"),
        ("escaped dots", "a/%2e%2e/b"),
        ("an escaped slash", "a%2Fb"),
        ("two slashes", "a//b"),
        ("two slashes at the end", "a//"),
        ("an escaped letter", "caf%C3%A9"),
        ("a semicolon", "a;v=1/b"),
        ("a part that is no escape", "a%zz"),
    ):
        url = f"https://agents.acme.example/team/{path}"
        add(f"whose: the whole host, {name}", on({**CARD, "url": url}, OWNER))
        add(f"whose: its path, {name}", on({**CARD, "url": url}, TEAM))
        add(
            f"whose: its path, {name}, from a listed issuer",
            on({**CARD, "url": url}, TEAM),
            {"issuers": [TEAM.did]},
        )

    # -- honest cards
    parties = {SAMPLE.did: SAMPLE.document()}
    for version, sample in SAMPLES.items():
        name = f"honest: the sample card of the A2A specification {version}"
        given = {"can": ["documents", "statusLists"], "answers": {"documents": parties}}
        add(name, on(sample, SAMPLE), **given)
        page = {k: v for k, v in sample.items() if k != "signatures"}
        page["capabilities"] = {**page["capabilities"], "extensions": [{"uri": EXTENSION}]}
        page["capabilities"]["extensions"][0]["params"] = {}
        credential = kit.credential(SAMPLE, intent_for(page), seconds=86400)
        entry = {"uri": EXTENSION, "params": {"vouchCredential": credential}}
        page["capabilities"] = {**page["capabilities"], "extensions": [entry]}
        signed = {**page, "signatures": sample["signatures"]}
        add(f"{name}, with the extension", kit.compact(signed), **given)
    python = {
        "name": "Billing agent",
        "supported_interfaces": [
            {"url": OWN, "protocol_binding": "https://bindings.example.net/x", "tenant": "t1"}
        ],
        "documentation_url": "https://docs.example.net/billing",
        "icon_url": "https://cdn.example.net/icon.png",
        "security_schemes": {"a": {"oauth2": {"token_url": "https://login.example.net/token"}}},
        "default_input_modes": ["text/plain"],
        "skills": [{**skill, "examples": ["https://docs.example.net/one"], "input_modes": ["a/b"]}],
    }
    add("honest: a whole card as Python programs write it", on(python, OWNER))
    free = {
        "$schema": "https://a2a.example.net/card.json",
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "authentication": {"schemes": ["Bearer"], "tokenUrl": "https://login.example.net/token"},
        "termsOfService": "https://agents.acme.example/terms",
    }
    add("honest: members that A2A leaves free", on({**CARD, **free}, OWNER))
    return out


# ---------------------------------------------------------------------------
# Both signatures, under a grant
# ---------------------------------------------------------------------------

#: The parties that sign with ML-DSA too.
WITH_TWO = {"company": COMPANY, "agent": AGENT}


def _stored() -> Dict[str, Any]:
    path = HERE / "vector.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def _mldsa_keys() -> Dict[str, Dict[str, str]]:
    """The ML-DSA-44 key pair of each of them: the one in vector.json, else a new
    one. An ML-DSA signature is new each time, so what it signed is kept too."""
    from vouch.crypto import data_integrity_hybrid, multikey

    kept = _stored().get("mldsa")
    if kept:
        return kept
    made = {}
    for name in WITH_TWO:
        public, secret = data_integrity_hybrid.generate_mldsa_keypair(44)
        made[name] = {
            "publicKey": multikey.encode_mldsa_public(public),
            "secretKey": base64.b64encode(secret).decode("ascii"),
        }
    return made


def signed_twice(party: Any, document: Dict[str, Any], key: Dict[str, str]) -> Dict[str, Any]:
    """``document`` with the Ed25519 proof and the ML-DSA proof."""
    from vouch.crypto import data_integrity, data_integrity_hybrid

    method = data_integrity.signer_verification_method(party.did)
    return data_integrity_hybrid.sign_proof_set(
        {name: value for name, value in document.items() if name != "proof"},
        ed25519_private_key=party.key,
        ed25519_verification_method=method,
        mldsa_secret_key=base64.b64decode(key["secretKey"]),
        mldsa_verification_method=data_integrity_hybrid.hybrid_verification_method_pair(method)[1],
        created=kit.CLOCK,
    )


def two_signature_cases(keys: Dict[str, Dict[str, str]]) -> List[Dict[str, Any]]:
    """A card under a grant from a trusted root, each with both signatures. The
    server needs both keys of the root. It needs both keys of the agent too, or
    a grant that names the second one."""
    kept = {case["name"]: case["card"] for case in _stored().get("cases", [])}
    out: List[Dict[str, Any]] = []
    add = adder(out)

    def pin(name: str) -> Dict[str, str]:
        return {"ed25519": WITH_TWO[name].multikey, "mldsa": keys[name]["publicKey"]}

    def card(name: str, names: Optional[str]) -> str:
        """The card in vector.json, when it is there. Its grant gives the ML-DSA
        key of ``names`` as the agent's."""
        if name in kept:
            return kept[name]
        page = declaring(CARD)
        wants = {"action": "operate", "target": OWN, "resource": "a2a:agent-card"}
        to: Dict[str, Any] = {"delegatee": AGENT.did}
        if names:
            to["delegateeKeys"] = {"mldsa": keys[names]["publicKey"]}
        given = kit.credential(COMPANY, {**wants, **to}, seconds=30 * 86400)
        given = signed_twice(COMPANY, given, keys["company"])
        wants = intent_for(page)
        made = kit.credential(AGENT, wants, seconds=86400, subject=kit.under([given], wants))
        return kit.compact(holding(page, signed_twice(AGENT, made, keys["agent"])))

    root = {COMPANY.did: pin("company")}
    for name, pins, names in (
        ("both keys of the agent are pinned", {AGENT.did: pin("agent")}, None),
        ("nothing says its second key", {}, None),
        ("the grant names its second key", {}, "agent"),
        ("the grant names another key", {}, "company"),
    ):
        name = f"both signatures under a grant: {name}"
        trust = {"roots": [COMPANY.did], "keys": {**root, **pins}}
        add(name, card(name, names), trust, sections={"credential": ...})
    return out


# ---------------------------------------------------------------------------
# Signing a card
# ---------------------------------------------------------------------------

#: What stands for a credential in the signed cards here. A real one is new
#: each time.
STAND_IN = {"id": "urn:example:credential"}


class Noted:
    """A signer that notes what it is asked to sign."""

    def __init__(self, did: str) -> None:
        self.did, self.intent, self.lasts = did, None, None

    def sign(
        self, *, intent: Dict[str, Any], valid_seconds: Optional[int], **_options: Any
    ) -> Dict[str, Any]:
        self.intent, self.lasts = intent, valid_seconds
        return STAND_IN


def signing() -> List[Dict[str, Any]]:
    """What a credential for each card says, and the card with it; or why the
    card cannot be signed."""
    from vouch.integrations.a2a import sign_agent_card

    kit.COUNT["ids"] = 0  # the same ids whatever was made before
    out: List[Dict[str, Any]] = []

    def add(name: str, card: Any, who: Any = OWNER, seed: int = 5, given: Any = None) -> None:
        signer = Noted(who.did)
        text = kit.compact(card)
        case = {
            "name": name,
            "issuer": who.did,
            "seed": base64.b64encode(bytes([seed] * 32)).decode(),
            "publicKey": base64.b64encode(who.raw).decode(),
            "parentCredential": given,
            "card": text,
            "intent": None,
            "validSeconds": None,
            "signed": None,
            "error": None,
        }
        try:
            case["signed"] = kit.compact(
                sign_agent_card(signer, json.loads(text), parent_credential=given)
            )
            case.update(intent=signer.intent, validSeconds=signer.lasts)
        except ValueError as refused:
            case["error"] = str(refused)
        out.append(case)

    page = declaring(CARD)
    signature = {"protected": "a", "signature": "b"}
    add("a card", CARD)
    add("a card that was signed before", {"vouchCredential": {"id": "x"}, **CARD})
    add("a card with signatures", {**CARD, "signatures": [signature]})
    add("the extension is declared", page)
    add("the extension has no params", declaring(CARD, params=...))
    add("the params of the extension are null", declaring(CARD, params=None))
    add("the params of the extension hold more", declaring(CARD, params={"a": 1.5}))
    add("the extension holds a credential from before", holding(page, {"id": "x"}))
    add("a credential from before in the old place", {**page, "vouchCredential": {"id": "x"}})
    add("signatures from before", {**page, "signatures": [signature]})
    add("signatures that are not A2A's", {**page, "signatures": "x"})
    for version, sample in SAMPLES.items():
        add(f"the sample card of the A2A specification {version}", sample, SAMPLE, 9)
    add("a card with a name alone", {"name": "x"})
    add("letters that are not ASCII", {**CARD, "name": "f\u00fcr \u6587\u4ef6 \U0001f4c4"})
    add("a path of its own", {**CARD, "url": "https://agents.acme.example/team/a"}, TEAM, 6)
    add("a key signs a card of any address", {**CARD, "endpoint": OTHERS}, AGENT, 2)

    grpc = {"url": "agents.acme.example:443", "protocolBinding": "GRPC"}
    add("a gRPC interface", {"name": "x", "supportedInterfaces": [grpc]})
    add("a gRPC interface, second", {**CARD, "supportedInterfaces": [{"url": OWN}, grpc]})

    grpc = {**grpc, "url": "agents.acme.example"}
    add("no: a gRPC interface with no port", {"name": "x", "supportedInterfaces": [grpc]})
    add("no: a number that is too large", declaring({**CARD, "n": [2**53]}))
    add("no: declared twice", {"capabilities": {"extensions": [{"uri": EXTENSION}] * 2}})
    add("no: params that are a list", declaring(CARD, params=[]))
    add("no: an address that is not plain", {**CARD, "url": "http://agents.acme.example/"})
    add("no: an address that is a number", {**CARD, "url": 7})
    add("no: an interface with no address", {**CARD, "supportedInterfaces": [{}]})
    add("no: interfaces that are a text", {**CARD, "supportedInterfaces": "x"})
    add("no: interfaces that are an object", {**CARD, "supported_interfaces": {}})
    add("no: interfaces that are true", {**CARD, "additionalInterfaces": True})
    add("no: interfaces that are a number", {**CARD, "additionalInterfaces": 1.5})
    strange = {"name": "x", "supportedInterfaces": [{"url": OWN, "tenant": "../other"}]}
    add("no: a tenant that is not one plain name", strange)
    add("no: no address where A2A puts it", {"name": "x", "URL": OWN})
    add("no: an address of somebody else", {**CARD, "endpoint": OTHERS})
    add("no: an address that is not https", {**CARD, "grpc": "agents.acme.example:443"})
    add("no: Signatures", {**CARD, "Signatures": [{"url": OTHERS}]})
    team = {**CARD, "url": "https://agents.acme.example/team/a", "x": OWN}
    add("no: another path of the host", team, TEAM, 6)
    add("no: a name that is not ASCII", {**CARD, "caf\u00e9 'x'": "https://\u00e9.example/"})
    add("no: a long address", {**CARD, "endpoint": OTHERS + "/" + "a" * 300})
    add("no: a long name", {**CARD, "n" * 300: OTHERS})
    two = {**CARD, "additionalInterfaces": places(OWN, OTHERS)}
    add("no: outside the grant", two, AGENT, 2, grant())
    add("no: outside one grant of the chain", two, AGENT, 2, [grant([OWN, OTHERS]), grant()])
    return out


def digests() -> List[Dict[str, Any]]:
    signed = json.loads(on(CARD, AGENT))
    given: Sequence[Any] = (
        ("a card", CARD),
        ("its credential does not count", signed),
        ("the order of its members does not count", dict(reversed(list(CARD.items())))),
        (
            "letters that are not ASCII",
            {**CARD, "name": "Rechnungen f\u00fcr \u6587\u4ef6 \U0001f4c4"},
        ),
        ("numbers", {**CARD, "a": 1.0, "b": 1e21, "c": 0.1, "d": -0.0, "e": 9007199254740991}),
        ("a credential further in is part of the card", {**CARD, "more": {"vouchCredential": 1}}),
        (
            "an address in the new place",
            {"name": "x", "supportedInterfaces": [{"url": OWN}, {"url": OTHERS}]},
        ),
        ("an address in both places", {"url": OWN, "supportedInterfaces": [{"url": OTHERS}]}),
        (
            "an empty address, and one in the new place",
            {"url": "", "supportedInterfaces": [{"url": OWN}]},
        ),
        ("a name alone", {"name": "Billing agent"}),
        ("nothing", {}),
        ("a name that is empty", {"name": "", "version": "1"}),
        ("an address that is a number", {"name": "x", "url": 7}),
    )
    return [{"name": name, "card": kit.compact(card), **read(card)} for name, card in given]


def extension_digests() -> List[Dict[str, Any]]:
    page = declaring(CARD)
    signature = {"protected": "a", "signature": "b"}
    given: Sequence[Any] = (
        ("before it is signed", page),
        ("its credential does not count", holding(page, {"any": 1})),
        ("no params is another card", declaring(CARD, params=...)),
        ("A2A's signatures do not count", {**page, "signatures": [signature]}),
        (
            "a credential of another extension is part of the card",
            holding(page, {"any": 1}, at=0),
        ),
    )
    return [
        {"name": f"extension: {name}", "card": kit.compact(card), **read(card)}
        for name, card in given
    ]


def unreadable() -> List[Dict[str, Any]]:
    """Texts that are no card. The first reading of the last few is a card that
    is signed."""
    good = on(CARD, AGENT)
    policy = kit.policy({"issuers": [AGENT.did]}, rules=RULES)
    other = json.dumps(OTHERS)
    return [
        {"name": name, "card": text, "policy": policy, "now": kit.NOW}
        for name, text in (
            ("nothing", ""),
            ("not JSON", "{"),
            ("the word null", "null"),
            ("a list", f"[{good}]"),
            ("a text", json.dumps(good)),
            ("text after the end", good + "x"),
            (
                "two addresses, and the last one was signed",
                good.replace("{", f'{{"url":{other},', 1),
            ),
            ("two addresses, and the first one was signed", good[:-1] + f',"url":{other}}}'),
            ("two credentials", good.replace("{", '{"vouchCredential":null,', 1)),
        )
    ]


def odd_json() -> List[Dict[str, Any]]:
    """Signed cards with odd JSON in A2A's signatures, which the digest leaves
    out."""
    page = declaring(CARD)
    signed = holding(page, kit.credential(AGENT, intent_for(page), seconds=86400))
    signed["signatures"] = [{"protected": "a", "signature": "b", "header": {"x": 0}}]
    odd = kit.compact(signed)
    assert odd.count('{"x":0}') == 1
    policy = kit.policy({"issuers": [AGENT.did]}, rules=RULES)
    return [
        {
            "name": f"in A2A's signatures, {name}",
            "card": odd.replace('{"x":0}', value),
            "policy": policy,
            "now": kit.NOW,
        }
        for name, value in (
            ("a member that is there twice", '{"x":0,"x":0}'),
            ("not a number", '{"x":NaN}'),
            ("a number with no end", '{"x":-Infinity}'),
            ("half of a character", '{"x":"\\ud800"}'),
            ("half of a character in a name", '{"\\udc00":0}'),
            ("a whole number above 2^53", '{"x":9007199254740993}'),
            ("a whole number under -2^53", '{"x":-9007199254740993}'),
            ("a whole number of 30 digits", '{"x":' + "9" * 30 + "}"),
            ("a large number with an exponent", '{"x":1e300}'),
            ("a number that no program can hold", '{"x":1e999}'),
            ("200 levels", '{"x":' + "[" * 200 + "]" * 200 + "}"),
        )
    ]


def build() -> Dict[str, Any]:
    kit.COUNT["ids"] = 0
    # New parts come last, so the cases from before them stay as they are.
    before = {"cases": cases(), "digests": digests(), "unreadable": unreadable()}
    extension = {"cases": extension_cases(), "digests": extension_digests()}
    places_of_an_agent = place_cases()
    odd = odd_json()
    signed = signing()
    keys = _mldsa_keys()
    return {
        "description": (
            "Whether the credential on an A2A Agent Card is good for that card. README.md says "
            "what each member is."
        ),
        "version": "1.0",
        "extension": EXTENSION,
        "cases": before["cases"]
        + extension["cases"]
        + places_of_an_agent
        + two_signature_cases(keys),
        "digests": before["digests"] + extension["digests"],
        "unreadable": before["unreadable"] + odd,
        "signing": signed,
        "mldsa": keys,
    }


if __name__ == "__main__":
    write(HERE / "vector.json", build())
