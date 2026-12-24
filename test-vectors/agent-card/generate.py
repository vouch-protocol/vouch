"""
Generate the vectors for the credential on an A2A Agent Card.

    PYTHONPATH=. python test-vectors/agent-card/generate.py [--check]

Every answer comes from ``vouch/guard/a2a.py``. An answer written here by hand is
one Python does not give yet: the case then says ``notYet``, and that goes away
by itself when Python gives it and this script runs again.
"""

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

RULES = [
    {"did": "*", "allow": [{"action": "operate", "target": "*", "resource": "a2a:agent-card"}]}
]
ANYBODY = {"allowAnyIssuer": True}
OWN = "https://agents.acme.example/a2a"
OTHERS = "https://other.example/a2a"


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
    from vouch.guard._cards import card_digest, card_identity

    return {"target": card_identity(card), "digest": card_digest(card)}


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


def cases() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    parties = {each.did: each.document() for each in (OWNER, TEAM, PORT)}

    def add(name: str, card: str, trust: Any = ANYBODY, *, soon: Any = None, **more: Any) -> None:
        """``soon``: the reason and the detail of a refusal that is to come."""
        issuer = json.loads(card).get("vouchCredential") or {}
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

    # -- who signed it
    listed = {"issuers": [AGENT.did]}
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
    def grant(target: Any = OWN, **more: Any) -> Dict[str, Any]:
        wants = {
            "action": "operate",
            "target": target,
            "resource": "a2a:agent-card",
            "delegatee": AGENT.did,
        }
        return kit.credential(COMPANY, wants, seconds=30 * 86400, **more)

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
    def places(*urls: str) -> List[Dict[str, Any]]:
        return [{"url": url, "protocolBinding": "JSONRPC"} for url in urls]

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


def build() -> Dict[str, Any]:
    kit.COUNT["ids"] = 0
    return {
        "description": (
            "Whether the credential on an A2A Agent Card is good for that card. README.md says "
            "what each member is."
        ),
        "version": "1.0",
        "cases": cases(),
        "digests": digests(),
        "unreadable": unreadable(),
    }


if __name__ == "__main__":
    write(HERE / "vector.json", build())
