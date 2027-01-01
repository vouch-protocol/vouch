"""
Generate the vectors for the guard's last checks: the DID revocation registry,
which workspace is calling, the agent card, and an amount that is asked for.

    PYTHONPATH=. python test-vectors/guard-late/generate.py [--check]

``vector.json`` holds whole decisions, in the form of ``../guard-decision``.
``steps.json`` cuts some of them into rounds. README.md says what each member is.
"""

import base64
import copy
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from extras_kit import bare, decide as decide_with, guard as kit, put, write  # noqa: E402

#: The checks of a call, in the order they are made.
ORDER = (
    "rules",
    "verify",
    "freshness",
    "epochs",
    "registry",
    "workspace",
    "card",
    "amount",
    "used",
)


# ---------------------------------------------------------------------------
# What Python answers
# ---------------------------------------------------------------------------


def make(case: Dict[str, Any], host: Any) -> Any:
    """The guard, with a registry and with bindings when the case has them."""
    options: Dict[str, Any] = {}
    if "registry" in host.can:
        options["revocation_registry"] = SimpleNamespace(
            is_revoked=lambda did: host.get("registry", did)
        )
    if case.get("workspace") is not None:
        from vouch.identity.spiffe import SpiffeBindings

        given = case["workspace"]
        options["spiffe"] = SpiffeBindings(
            given["bindings"],
            trust_domains=given["trustDomains"],
            accept_presented=given["acceptPresented"],
            clock_skew_seconds=given["clockSkewSeconds"],
        )
    from vouch.guard import Guard

    built = Guard.__init__

    def with_options(self: Any, *args: Any, **named: Any) -> None:
        built(self, *args, **named, **options)

    with mock.patch.object(Guard, "__init__", with_options):
        return made(case, host)


made = kit.guard_for


def asking(case: Dict[str, Any]) -> Any:
    """How the call of ``case`` is put to its guard."""

    def ask(guard: Any, host: Any) -> Any:
        if "card" in case:
            from vouch.guard.a2a import check_agent_card

            return check_agent_card(guard, json.loads(case["card"]), single_use=case["singleUse"])
        call = {name: value for name, value in case["call"].items() if name != "peerRead"}
        if "amount" in host.can:
            call["amount"] = lambda: host.get("amount", "call")
        return guard.check(case["credential"], kit.call_for(call))

    return ask


def decide(case: Dict[str, Any]) -> Dict[str, Any]:
    return decide_with(case, asking(case), make)


def step(case: Dict[str, Any], answers: Dict[str, Any]) -> Dict[str, Any]:
    """One round: what the guard does with the answers it has so far. It asks a
    registry when all before that passed, and for an amount after that. The
    Python guard asks a registry about one DID after another, and stops at the
    first that is not clear. A guard that works in rounds asks about all of them."""
    seen = copy.deepcopy(answers)
    late = [kind for kind in ("registry", "amount") if kind in case["can"]]
    reply: Dict[str, Any] = {}
    for number in range(len(late) + 1):
        can = [kind for kind in case["can"] if kind not in late[number:]]
        names: List[str] = []
        while True:
            with put(asking(case), make):
                reply = kit.step(bare({**case, "can": can}), seen)
            wants = reply.get("fetch", {}).get("registry", [])
            if not wants:
                break
            names += wants
            seen.setdefault("registry", {}).update({name: False for name in wants})
        if names:
            return {"next": "fetch", "fetch": {"registry": names}}
        if reply["next"] == "fetch":
            break
    return reply


# ---------------------------------------------------------------------------
# The cases
# ---------------------------------------------------------------------------

COMPANY, AGENT, HELPER = kit.Party(1), kit.Party(2), kit.Party(3)
WEB = kit.Party(5, "did:web:agent.example")
PQ = kit.Party(0, "did:web:pq.example", raw=bytes(31) + b"\x01")
#: An agent that signs its calls and its bindings with Ed25519 and ML-DSA.
TWO = kit.Party(7)
HOME, AWAY = "spiffe://example.org/agent", "spiffe://example.org/other"
PLAIN = {"action": "read", "resource": "reports/q3"}
FETCHES = ["documents", "logs", "statusLists"]
ONLY_AGENT = kit.policy({"issuers": [AGENT.did]})
ROOTS = kit.policy({"roots": [COMPANY.did]})
CARD_RULES = [
    {"did": "*", "allow": [{"action": "operate", "target": "*", "resource": "a2a:agent-card"}]}
]


def _stored() -> Dict[str, Any]:
    path = HERE / "vector.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def _two_mldsa() -> Dict[str, str]:
    """TWO's ML-DSA-44 key pair: the one in vector.json, else a new one. An
    ML-DSA signature is new each time, so what it signed is kept too
    (:func:`two_proofs`)."""
    kept = _stored().get("mldsa")
    if kept:
        return kept
    from vouch.crypto import data_integrity_hybrid, multikey

    public, secret = data_integrity_hybrid.generate_mldsa_keypair(44)
    return {
        "publicKey": multikey.encode_mldsa_public(public),
        "secretKey": base64.b64encode(secret).decode("ascii"),
    }


TWO_MLDSA = _two_mldsa()


def _signed_twice() -> Dict[str, Any]:
    """What vector.json holds signed with both proofs, by its body."""
    found: Dict[str, Any] = {}

    def walk(value: Any) -> None:
        if isinstance(value, str) and value.startswith("{"):
            try:
                value = json.loads(value)
            except ValueError:
                return
        if isinstance(value, dict):
            proof = value.get("proof")
            suites = [p.get("cryptosuite") for p in proof] if isinstance(proof, list) else []
            if suites == ["eddsa-jcs-2022", "mldsa44-jcs-2024"] and value.get("issuer") == TWO.did:
                body = {k: v for k, v in value.items() if k != "proof"}
                found[kit.compact(body)] = value
            for one in value.values():
                walk(one)
        elif isinstance(value, list):
            for one in value:
                walk(one)

    walk(_stored().get("cases", []))
    return found


SIGNED_TWICE = _signed_twice()


def two_proofs(document: Dict[str, Any]) -> Dict[str, Any]:
    """``document`` signed by TWO with both proofs, Ed25519 and ML-DSA-44: as
    vector.json holds it, else anew."""
    from vouch.crypto import data_integrity, data_integrity_hybrid

    body = {key: value for key, value in document.items() if key != "proof"}
    if kit.compact(body) in SIGNED_TWICE:
        return SIGNED_TWICE[kit.compact(body)]
    method = data_integrity.signer_verification_method(TWO.did)
    return data_integrity_hybrid.sign_proof_set(
        body,
        ed25519_private_key=TWO.key,
        ed25519_verification_method=method,
        mldsa_secret_key=base64.b64decode(TWO_MLDSA["secretKey"]),
        mldsa_verification_method=data_integrity_hybrid.hybrid_verification_method_pair(method)[1],
        created=kit.CLOCK,
    )


class Cases:
    def __init__(self) -> None:
        self.made: List[Dict[str, Any]] = []

    def add(self, name: str, by: Optional[str], shown: Any = None, **more: Any) -> Dict[str, Any]:
        """``by``: the check that refuses the call. None: it is allowed."""
        case: Dict[str, Any] = {"name": name, "by": by}
        for member in ("beats", "languages", "why", "freeNote"):
            if member in more:
                case[member] = more.pop(member)
        kinds = more.pop("can", [])
        case["policy"] = more.pop("policy", ONLY_AGENT)
        if "card" not in more:
            case["credential"] = kit.compact(shown)
            case["call"] = more.pop("call", PLAIN)
        case.update(
            {
                "now": kit.NOW,
                "revokedList": None,
                "can": [*FETCHES, *kinds],
                "answers": {},
                "store": "first",
                **more,
            }
        )
        if any(case["name"] == other["name"] for other in self.made):
            raise AssertionError(f"two cases are named {name!r}")
        case.update(decide(case))
        if case["expect"]["allowed"] != (by is None):
            raise AssertionError(f"{name}: {case['expect']}")
        # What the host could not answer is named in the words of Python.
        if any(None in case["answers"].get(kind, {}).values() for kind in ("registry", "amount")):
            case["freeNote"] = True
        self.made.append(case)
        return case

    def first(self, by: str, beats: str, given: Dict[str, Any], mended: Dict[str, Any]) -> None:
        """A case that two checks refuse. ``mended`` takes the first problem
        away, which shows that the second is real."""
        name = f"order: {by} before {beats}"
        case = self.add(name, by, **given, beats=beats)["expect"]
        other = Cases().add(name, beats, **{**given, **mended})["expect"]
        if (case["reason"], case["detail"]) == (other["reason"], other["detail"]):
            raise AssertionError(f"{name}: both refusals read the same")


def signed(who: Any = AGENT, resource: str = "reports/q3", amount: Any = ..., **more: Any) -> Any:
    return kit.credential(who, kit.intent(resource=resource, amount=amount), **more)


def grant(who: Any, to: Any, parent: Any = None, **more: Any) -> Any:
    wants = kit.intent(resource="reports", delegatee=to.did, **more)
    if parent is not None:
        return kit.sub_grant(who, parent, wants, seconds=1800)
    return kit.credential(who, wants, seconds=3600)


def acting(who: Any, grants: List[Any], amount: Any = ...) -> Any:
    wants = kit.intent(amount=amount)
    return kit.credential(who, wants, subject=kit.under(grants, wants))


def binding(who: Any, name: str = HOME, start: int = -60, seconds: int = 86400) -> Any:
    subject = {"id": who.did, "spiffeId": name, "trustDomain": name.split("/")[2]}
    return who.sign(
        {
            "@context": kit.CONTEXTS,
            "type": ["VerifiableCredential", "VouchSpiffeBinding"],
            "id": f"urn:uuid:00000000-0000-4000-a000-{abs(start):012x}",
            "issuer": who.did,
            "validFrom": kit.at(start),
            "validUntil": kit.at(start + seconds),
            "credentialSubject": subject,
        }
    )


def bound(*bindings: Any, **changes: Any) -> Dict[str, Any]:
    given = {"trustDomains": None, "acceptPresented": False, "clockSkewSeconds": 30, **changes}
    return {"bindings": list(bindings), **given}


def registry(out: Cases) -> None:
    def add(name: str, by: Optional[str], shown: Any, says: Dict[str, Any], **more: Any) -> None:
        out.add(
            f"registry: {name}", by, shown, can=["registry"], answers={"registry": says}, **more
        )

    good = signed()
    add("the agent is not revoked", None, good, {AGENT.did: False})
    add("the agent is revoked", "registry", good, {AGENT.did: True})
    add("it cannot say", "registry", good, {AGENT.did: None})
    under = acting(AGENT, [grant(COMPANY, AGENT)])
    nobody = {AGENT.did: False, COMPANY.did: False}
    add("nobody in the chain is revoked", None, under, nobody, policy=ROOTS)
    add(
        "who gave the grant is revoked",
        "registry",
        under,
        {**nobody, COMPANY.did: True},
        policy=ROOTS,
    )
    add(
        "it cannot say it of who gave the grant",
        "registry",
        under,
        {**nobody, COMPANY.did: None},
        policy=ROOTS,
    )
    add(
        "the agent under a grant is revoked",
        "registry",
        under,
        {**nobody, AGENT.did: True},
        policy=ROOTS,
    )
    top = grant(COMPANY, HELPER)
    long = acting(AGENT, [top, grant(HELPER, AGENT, top)])
    all_three = {**nobody, HELPER.did: False}
    add("nobody of three is revoked", None, long, all_three, policy=ROOTS)
    add(
        "the one in the middle is revoked",
        "registry",
        long,
        {**all_three, HELPER.did: True},
        policy=ROOTS,
    )
    add(
        "the first that is not clear counts: one is revoked",
        "registry",
        long,
        {AGENT.did: False, COMPANY.did: True, HELPER.did: None},
        policy=ROOTS,
    )
    add(
        "the first that is not clear counts: it cannot say it of one",
        "registry",
        long,
        {AGENT.did: False, COMPANY.did: None, HELPER.did: True},
        policy=ROOTS,
    )
    add(
        "a presentation is asked about too",
        "registry",
        good,
        {AGENT.did: True},
        call={**PLAIN, "consume": False},
    )
    out.add(
        "registry: a call that is refused before is not asked about",
        "verify",
        signed(start=-900),
        can=["registry"],
    )
    out.add(
        "registry: a call that no rule allows is not asked about",
        "rules",
        signed(resource="letters/1"),
        call={"action": "read", "resource": "letters/1"},
        can=["registry"],
    )


def workspace(out: Cases) -> None:
    good = signed()
    here = {**PLAIN, "peerSpiffeId": HOME}

    def add(
        name: str, by: Optional[str], given: Any, call: Any = here, shown: Any = good, **more: Any
    ) -> None:
        out.add(f"workspace: {name}", by, shown, call=call, workspace=given, **more)

    home = bound(binding(AGENT))
    add("the one it is bound to", None, home)
    add("none was read", "workspace", home, PLAIN)
    add("an empty text", "workspace", home, {**PLAIN, "peerSpiffeId": ""})
    for name, value in (
        ("a name that is no SPIFFE ID", "agent"),
        ("a trust domain and no workload", "spiffe://example.org"),
        ("a name in capital letters", "spiffe://Example.org/agent"),
        ("a slash more", HOME + "/"),
    ):
        add(name, "workspace", home, {**PLAIN, "peerSpiffeId": value})
    add("another workload", "workspace", home, {**PLAIN, "peerSpiffeId": AWAY})
    add(
        "the same workload in another trust domain",
        "workspace",
        home,
        {**PLAIN, "peerSpiffeId": "spiffe://other.example/agent"},
    )
    add("nobody is bound", "workspace", bound())
    add("somebody else is bound to it", "workspace", bound(binding(HELPER)))
    add("two workloads, and it is the second", None, bound(binding(AGENT, AWAY), binding(AGENT)))
    ended = binding(AGENT, start=-7200, seconds=3600)
    add("the binding has ended", "workspace", bound(ended))
    add("the binding ended 30 seconds ago", None, bound(binding(AGENT, start=-3600, seconds=3570)))
    add(
        "the binding ended 31 seconds ago",
        "workspace",
        bound(binding(AGENT, start=-3600, seconds=3569)),
    )
    two_minutes = bound(binding(AGENT, start=-3600, seconds=3480), clockSkewSeconds=120)
    add("the binding ended two minutes ago, and this server takes that", None, two_minutes)
    add("the binding starts in 31 seconds", "workspace", bound(binding(AGENT, start=31)))
    add("one binding has ended, and another has not", None, bound(ended, binding(AGENT)))
    add(
        "one binding has ended, and another is for another workload",
        "workspace",
        bound(ended, binding(AGENT, AWAY)),
    )
    add(
        "its trust domain is one this server takes",
        None,
        bound(binding(AGENT), trustDomains=["example.org"]),
    )
    # A server does not start with a binding from a domain it does not take.
    add(
        "a trust domain this server does not take",
        "workspace",
        bound(trustDomains=["other.example"]),
    )
    add(
        "this server takes no trust domain",
        "workspace",
        bound(trustDomains=[]),
        languages=kit.NOT_GO,
        why="In the Go options an empty list means that any trust domain counts.",
    )
    under = acting(AGENT, [grant(COMPANY, AGENT)])
    add("an agent under a grant", None, home, shown=under, policy=ROOTS)
    add(
        "who gave the grant is bound, and not the agent",
        "workspace",
        bound(binding(COMPANY)),
        shown=under,
        policy=ROOTS,
    )

    # -- an agent at a domain: the key its call was checked with
    web_policy = kit.policy({"issuers": [WEB.did]})
    at_domain = dict(
        shown=signed(WEB), policy=web_policy, answers={"documents": {WEB.did: WEB.document()}}
    )
    add("an agent at a domain", None, bound(binding(WEB)), **at_domain)
    add(
        "an agent at a domain, and its binding was changed",
        "workspace",
        bound(dict(binding(WEB), note="x")),
        **at_domain,
    )
    other_key = kit.Party(7, WEB.did)
    add(
        "an agent at a domain, and its binding has an older key",
        "workspace",
        bound(binding(other_key)),
        **at_domain,
    )
    add(
        "an agent at a domain, and one of its bindings has its key",
        None,
        bound(binding(other_key), binding(WEB)),
        **at_domain,
    )

    # -- a binding that comes with the call
    def sent(given: Any, name: str = HOME) -> Dict[str, Any]:
        return {**PLAIN, "peerSpiffeId": name, "spiffeBinding": given}

    takes = bound(acceptPresented=True)
    add("a binding that came with the call", None, takes, sent(binding(AGENT)))
    add(
        "a binding that came with the call, and this server takes none",
        "workspace",
        bound(),
        sent(binding(AGENT)),
    )
    add(
        "a binding of somebody else that came with the call",
        "workspace",
        takes,
        sent(binding(HELPER)),
    )
    add("a binding that came with the call and has ended", "workspace", takes, sent(ended))
    add(
        "a binding that came with the call and was changed",
        "workspace",
        takes,
        sent(dict(binding(AGENT), note="x")),
    )
    add(
        "a binding that came with the call, for another workload",
        "workspace",
        takes,
        sent(binding(AGENT, AWAY)),
    )
    add("something that came with the call and is no binding", "workspace", takes, sent("x"))
    kept_and_sent = bound(binding(AGENT, AWAY), acceptPresented=True)
    add(
        "the binding that came with the call fits, and the kept one does not",
        None,
        kept_and_sent,
        sent(binding(AGENT)),
    )
    add(
        "the kept binding fits, and the one that came does not",
        None,
        bound(binding(AGENT), acceptPresented=True),
        sent(ended),
    )
    add(
        "a binding for the workload that came from a domain this server does not take",
        "workspace",
        bound(acceptPresented=True, trustDomains=["other.example"]),
        sent(binding(AGENT)),
    )
    add(
        "a binding that came with a call of an agent at a domain",
        None,
        takes,
        sent(binding(WEB)),
        **at_domain,
    )

    # -- an agent that signs with a post-quantum key too
    vectors = json.loads(
        (kit.VECTORS / "require-suites" / "vector.json").read_text(encoding="utf-8")
    )
    keys = {"ed25519": vectors["publicKey"], "mldsa": vectors["mldsaPublicKey"]}
    users = {"action": "read", "resource": "https://api.example.com/v1/users", "peerSpiffeId": HOME}
    any_place = [{"did": "*", "allow": [{"id": "all", "action": "read", "resource": "**"}]}]

    def with_two(key: Any, which: str) -> Dict[str, Any]:
        text = kit.policy({"keys": {PQ.did: key}}, target="users", rules=any_place)
        answers = {"documents": {PQ.did: None}}
        return dict(shown=vectors["credentials"][which], policy=text, answers=answers)

    both = with_two(keys, "Ed25519 and ML-DSA-44")
    own = {**users, "spiffeBinding": binding(PQ)}
    add(
        "an agent with two proofs, and a kept binding with the Ed25519 proof alone",
        "workspace",
        bound(binding(PQ)),
        users,
        **both,
    )
    add(
        "an agent with two proofs, and a binding that came with the call",
        "workspace",
        takes,
        own,
        **both,
    )
    one = with_two(vectors["publicKey"], "classical")
    add("an agent with one proof, and a binding that came with the call", None, takes, own, **one)

    # -- an agent whose bindings carry two proofs too
    def own_id(make: Any, *args: Any) -> Any:
        """What ``make`` signs, with an id of its own, so that the cases after
        it keep theirs."""
        made = make(*args, id="urn:uuid:00000000-0000-4000-8000-0000000007e0")
        kit.COUNT["ids"] -= 1
        return made

    pin = {"ed25519": TWO.multikey, "mldsa": TWO_MLDSA["publicKey"]}
    twice = dict(
        shown=two_proofs(own_id(signed, TWO)),
        policy=kit.policy({"issuers": [TWO.did], "keys": {TWO.did: pin}}),
    )
    kept_two, kept_one = two_proofs(binding(TWO)), binding(TWO)
    cut = {**kept_two, "proof": [kept_two["proof"][0]]}
    wrong_key = dict(
        twice, policy=kit.policy({"issuers": [TWO.did], "keys": {TWO.did: TWO.multikey}})
    )
    add("two proofs on the call and on the kept binding", None, bound(kept_two), **twice)
    add(
        "two proofs on the call, and the Ed25519 proof alone on the kept binding",
        "workspace",
        bound(kept_one),
        **twice,
    )
    add(
        "two proofs on the call and on the binding that came with it",
        None,
        takes,
        sent(kept_two),
        **twice,
    )
    add(
        "two proofs on the call, and the ML-DSA proof cut from the binding that came with it",
        "workspace",
        takes,
        sent(cut),
        **twice,
    )
    add(
        "two proofs on the binding, and no ML-DSA key pinned for the agent",
        "verify",
        bound(kept_two),
        **wrong_key,
    )

    # -- a server that looked, and checks no workspace
    reads_it = [name for name in kit.ALL if name not in ("python", "typescript")]
    unchecked = out.add(
        "workspace: this server does not check it", "workspace", good, call=here, freeNote=True
    )
    out.made.append(
        {
            **unchecked,
            "name": "workspace: this server looked, found none, and does not check it",
            "languages": reads_it,
            "why": (
                "This guard does not start when a server reads the certificate and does not check "
                "the workspace."
            ),
            "call": {**PLAIN, "peerRead": True},
        }
    )
    add("the server looked, and found none", "workspace", home, {**PLAIN, "peerRead": True})
    add("the server looked, and found it", None, home, {**here, "peerRead": True})


def amounts(out: Cases) -> None:
    def add(name: str, by: Optional[str], says: Any, states: Any = 5, **more: Any) -> None:
        shown = signed(amount=states)
        out.add(
            f"amount: {name}", by, shown, can=["amount"], answers={"amount": {"call": says}}, **more
        )

    add("the one that was signed", None, 5)
    add("5.0 is 5", None, 5.0)
    add("5 is 5.0", None, 5, 5.0)
    add("nothing is spent", None, 0, 0)
    add("less than nothing", None, -5, -5)
    add("the largest that every language holds", None, 2**53 - 1, 2**53 - 1)
    add("another one", "amount", 500)
    add("no amount was signed", "amount", 5, ...)
    add("a text was signed", "amount", 5, "5")
    add("the host cannot say", "amount", None)
    add("a text", "amount", "5")
    add("true", "amount", True, 1)
    add("a number past the largest", "amount", 2**53, 2**53)
    add("a list", "amount", [5])
    capped = grant(COMPANY, AGENT, policy={"maxSpend": 100})
    for name, says, states, by in (
        ("within what the grant allows", 100, 100, None),
        ("within what the grant allows, and it spends more", 5000, 100, "amount"),
    ):
        out.add(
            f"amount: {name}",
            by,
            acting(AGENT, [capped], states),
            policy=ROOTS,
            can=["amount"],
            answers={"amount": {"call": says}},
        )
    out.add(
        "amount: a call that is refused before is not asked about",
        "verify",
        signed(start=-900, amount=5),
        can=["amount"],
    )


def card(who: Any, change: Any = None, **more: Any) -> str:
    from vouch.guard._cards import read_card

    page = {"name": "Billing agent", "url": "https://agent.example/a2a"}
    wants = {
        "action": "operate",
        "target": page["url"],
        "resource": "a2a:agent-card",
        "cardDigest": read_card(page)["digest"],
    }
    page["vouchCredential"] = kit.credential(who, wants, **more)
    return kit.compact({**page, **(change or {})})


def cards(out: Cases) -> None:
    """``../agent-card`` has the cards themselves. Here is what comes before."""
    listed = kit.policy({"issuers": [AGENT.did]}, rules=CARD_RULES)
    given = dict(policy=listed, can=["registry"], singleUse=False)
    clear = {"answers": {"registry": {AGENT.did: False}}}
    out.add("card: the registry is asked about it too", None, card=card(AGENT), **given, **clear)
    out.add(
        "card: its agent is revoked",
        "registry",
        card=card(AGENT),
        **given,
        answers={"registry": {AGENT.did: True}},
    )


def orders(out: Cases) -> None:
    """Each check, and the ones that come after it."""
    revoked = {"registry": {AGENT.did: True}}
    clear = {"registry": {AGENT.did: False}}
    away = {**PLAIN, "peerSpiffeId": AWAY}
    home = {**PLAIN, "peerSpiffeId": HOME}
    here = bound(binding(AGENT))
    never = [{"did": "*", "allow": [{"action": "write", "resource": "reports/**"}]}]
    first = out.first

    first(
        "rules",
        "registry",
        dict(
            shown=signed(),
            policy=kit.policy({"issuers": [AGENT.did]}, rules=never),
            can=["registry"],
        ),
        dict(policy=ONLY_AGENT, answers=revoked),
    )
    first(
        "verify",
        "registry",
        dict(shown=signed(start=-900), can=["registry"]),
        dict(shown=signed(), answers=revoked),
    )
    vitals = kit.Party(20)
    session = kit.policy(
        {"issuers": [AGENT.did]},
        freshness={"tiers": {"routine": {"requireSession": True}}},
        heartbeat={"vitals": [vitals.did]},
    )
    live = {**PLAIN, "livePass": kit.live_pass(vitals, AGENT.did)}
    first(
        "freshness",
        "registry",
        dict(shown=signed(), policy=session, can=["registry"]),
        dict(call=live, answers=revoked),
    )
    old = acting(AGENT, [grant(COMPANY, AGENT, delegateeEpoch=2)])
    first(
        "epochs",
        "registry",
        dict(
            shown=old,
            policy=ROOTS,
            can=["epochs", "registry"],
            answers={"epochs": {AGENT.did: {"epoch": 3}}},
        ),
        dict(answers={"epochs": {AGENT.did: {"epoch": 2}}, **revoked}),
    )
    first(
        "registry",
        "workspace",
        dict(shown=signed(), call=away, workspace=here, can=["registry"], answers=revoked),
        dict(answers=clear),
    )
    spends = dict(shown=signed(amount=5), can=["registry", "amount"], answers=revoked)
    first("registry", "amount", spends, dict(answers={**clear, "amount": {"call": 500}}))
    first(
        "registry",
        "used",
        dict(shown=signed(), can=["registry"], answers=revoked, store="used"),
        dict(answers=clear),
    )
    first(
        "workspace",
        "amount",
        dict(shown=signed(amount=5), call=away, workspace=here, can=["amount"]),
        dict(call=home, answers={"amount": {"call": 500}}),
    )
    first(
        "workspace",
        "used",
        dict(shown=signed(), call=away, workspace=here, store="used"),
        dict(call=home),
    )
    first(
        "amount",
        "used",
        dict(
            shown=signed(amount=5), can=["amount"], answers={"amount": {"call": 500}}, store="used"
        ),
        dict(answers={"amount": {"call": 5}}),
    )
    page = dict(policy=kit.policy({"issuers": [AGENT.did]}, rules=CARD_RULES), singleUse=True)
    changed = card(AGENT, {"name": "Another agent"})
    first(
        "registry",
        "card",
        dict(card=changed, can=["registry"], answers=revoked, **page),
        dict(answers=clear),
    )
    first(
        "workspace",
        "card",
        dict(card=changed, workspace=here, **page),
        dict(workspace=None),
    )
    first("card", "used", dict(card=changed, store="used", **page), dict(card=card(AGENT)))

    # -- all of it at one time
    everything = acting(AGENT, [grant(COMPANY, AGENT, delegateeEpoch=3)], 5)
    out.add(
        "everything the last checks ask for",
        None,
        everything,
        policy=ROOTS,
        call=home,
        workspace=here,
        can=["epochs", "registry", "amount"],
        answers={
            "epochs": {AGENT.did: {"epoch": 3}},
            "registry": {AGENT.did: False, COMPANY.did: False},
            "amount": {"call": 5},
        },
    )


def build_cases() -> List[Dict[str, Any]]:
    kit.COUNT["ids"] = 0
    out = Cases()
    for group in (registry, workspace, cards, amounts, orders):
        group(out)
    return out.made


# ---------------------------------------------------------------------------
# One round after another
# ---------------------------------------------------------------------------

#: The cases of vector.json that steps.json cuts into rounds.
IN_ROUNDS = (
    "registry: the agent is not revoked",
    "registry: the agent is revoked",
    "registry: it cannot say",
    "registry: nobody of three is revoked",
    "registry: the first that is not clear counts: one is revoked",
    "registry: the first that is not clear counts: it cannot say it of one",
    "registry: a call that is refused before is not asked about",
    "workspace: the one it is bound to",
    "workspace: another workload",
    "workspace: an agent at a domain",
    "amount: the one that was signed",
    "amount: another one",
    "amount: the host cannot say",
    "amount: a call that is refused before is not asked about",
    "card: the registry is asked about it too",
    "order: epochs before registry",
    "order: registry before amount",
    "order: card before used",
    "everything the last checks ask for",
)


def rounds_of(case: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Each round for a case: the answers so far, and what the guard says."""
    out: List[Dict[str, Any]] = []
    answers: Dict[str, Dict[str, Any]] = {}
    while True:
        reply = step(case, answers)
        out.append({"answers": copy.deepcopy(answers), "reply": reply})
        if reply["next"] != "fetch":
            break
        for kind, names in reply["fetch"].items():
            given = case["answers"].get(kind, {})
            answers.setdefault(kind, {}).update({name: given.get(name, False) for name in names})
    last = out[-1]["reply"]
    picked = {"first": "ifFirst", "used": "ifUsed", "error": "ifFailed"}[case["store"]]
    decision = last["decision"] if last["next"] == "done" else last[picked]
    if decision != case["expect"]:
        raise AssertionError(f"{case['name']}: the rounds end in another decision")
    return out


def build() -> Dict[str, Dict[str, Any]]:
    cases = build_cases()
    wins = {(case["by"], case["beats"]) for case in cases if "beats" in case}
    # A card spends nothing, so no case has both a card and an amount.
    pairs = set(zip(ORDER[3:], ORDER[4:])) - {("card", "amount")}
    if not pairs <= wins:
        raise AssertionError(f"no case for these: {pairs - wins}")
    by_name = {case["name"]: case for case in cases}
    return {
        "vector.json": {
            "description": (
                "The whole decision of a guard, for the checks it makes last. README.md says what "
                "each member is."
            ),
            "version": "1.0",
            "order": list(ORDER),
            "cases": cases,
            "mldsa": TWO_MLDSA,
        },
        "steps.json": {
            "description": (
                "The same decisions, one round after another: the answers a host has so far, and "
                "what the guard says. ../guard-decision/README.md says how to run them."
            ),
            "version": "1.0",
            "cases": [{"case": name, "rounds": rounds_of(by_name[name])} for name in IN_ROUNDS],
        },
    }


if __name__ == "__main__":
    for file, content in build().items():
        write(HERE / file, content)
