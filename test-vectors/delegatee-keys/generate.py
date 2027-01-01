"""
Write test-vectors/delegatee-keys/vector.json: grants that name the
post-quantum keys of the agent they are for (Specification 9.2).

``cases``: each has a ``request`` for the core's decision (``verify_decision``)
and the answer: ``{"valid": true, "keyNamedBy": DID or null}``,
``{"valid": false, "reason": ...}``, or ``{"error": ...}`` where the core
raises because it knows no ML-DSA key (``missing_mldsa_key``) or was not told
whom the server names (``names_not_sent``). Where no post-quantum proof is asked
for, the core answers all the same, with ``"namesNotSent": true``. A language with a verifier of its own
gives the same keys, roots and names to it and must reach the same answer.

``lines``: the line ``vouch whoami --keys`` prints, read and written.

``names``: the DIDs a policy names one by one.

``walks``: ``noteNamedKeys``, for a host that checks the grants of a chain one
by one: what is named so far, one more grant, and what is named then.

``fleets``: chains for the fleet verifier, with the Ed25519 roots, the ML-DSA
keys and the answer.

``guards``: a call for a whole guard: its policy, the id of its job counter,
the DIDs its adapter names, and the answer. All are under a job card, with the
owner alone pinned unless the name says otherwise. A guard asks for both
signatures there too, and takes each agent's ML-DSA key from the card or the
grant above it. An agent whose key none of them names is checked on its
Ed25519 proof, under the card of a pinned owner alone. An entry with
``documents`` says what the guard's fetch of a DID document gives, for each
DID. What it gives may be anything: ``{}``, another DID's document, a document
without an ``id``, or no object at all. ``bodies`` gives the text a server
sent in place of a document, such as an empty one. ``logs`` says the same of a did:webvh
DID's log, as text, or null where the fetch failed.

``webhooks``: a request to a Hasura webhook that gives roles to DIDs: the
policy, the roles, the header lines and the answer. A DID with a role is one
the server names itself.

``vitalsKeys``: a job card counted at a vitals service, the keys a server has
for its owner and for the service, and the service's keys that count.

``tiers``: ``strictestTier``, the tier of a call under the agents above it.

ML-DSA signatures are randomized, so every run writes new keys and proofs,
and each run's output is an equally good vector. ``replay`` below is also what
tests/test_delegatee_keys_vector.py runs.

    PYTHONPATH=. python test-vectors/delegatee-keys/generate.py
"""

import copy
import importlib.util
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from tests._delegatee_keys import FIELD, TARGET, Party, call, grant, signed  # noqa: E402
from vouch import _corecall  # noqa: E402
from vouch.delegation.grants import read_agent_line  # noqa: E402
from vouch.job._rules import call_resource, issue, new_ids  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SIGNED_AT = datetime(2026, 12, 31, 12, 0, 0, tzinfo=timezone.utc)
NOW = "2026-12-31T12:01:00Z"
MISSING = "missing_mldsa_key"


def replay(request: Dict[str, Any]) -> Dict[str, Any]:
    """The core's answer to a case, in the vector's form."""
    try:
        answer = _corecall.call("verify_decision", copy.deepcopy(request))
    except ValueError as e:
        known = {MISSING: MISSING, "callersByName must be sent": "names_not_sent"}
        return {"error": next((name for said, name in known.items() if said in str(e)), str(e))}
    if answer["valid"]:
        said = {"valid": True, "keyNamedBy": answer["passport"].get("keyNamedBy")}
        return {**said, **({"namesNotSent": True} if answer.get("namesNotSent") else {})}
    return {"valid": False, "reason": answer["reason"]}


def _request(credential: Any, roots: List[Party], pinned: List[Party], **more: Any) -> Any:
    keys = {name: {} for name in ("mldsa", "slhdsa128")}
    for party in pinned:
        for name, key in party.keys.items():
            keys[name][party.did] = key
    request = {
        "credential": json.dumps(credential, separators=(",", ":")),
        "now": NOW,
        "trustedRoot": [root.did for root in roots],
        "mldsaKeys": keys["mldsa"],
        "slhdsa128Keys": keys["slhdsa128"],
        "callersByName": [],
        "checkStatus": False,
        **more,
    }
    return {name: value for name, value in request.items() if value is not None}


def _with_field(credential: Dict[str, Any], who: Party, value: Any) -> Dict[str, Any]:
    changed = copy.deepcopy(credential)
    changed["credentialSubject"]["intent"][FIELD] = value
    return who.seal(changed)


def cases() -> List[Dict[str, Any]]:
    owner, lead, helper, last = (Party() for _ in range(4))
    bigger, two = Party(65), Party(slhdsa128=True)
    root2 = Party()
    out: List[Dict[str, Any]] = []

    def add(name: str, credential: Any, roots: Any = None, pinned: Any = None, **more: Any) -> None:
        request = _request(credential, roots or [owner], pinned or [owner], **more)
        out.append({"name": name, "request": request, "expect": replay(request)})

    lax = {"requirePostQuantum": False}
    first = grant(owner, lead)
    second = grant(lead, helper, first)
    third = grant(helper, last, second)
    add("good-one-grant", call(lead, first))
    add("good-two-grants", call(helper, second))
    add("good-three-grants", call(last, third))
    add("good-ml-dsa-65", call(bigger, grant(owner, bigger)))
    add("good-slh-dsa-beside-ml-dsa", call(two, grant(owner, two)))
    add("good-mixed-levels", call(helper, grant(bigger, helper, grant(owner, bigger))))
    bare = grant(owner, lead, names=False)
    add("good-no-field-and-a-pin", call(lead, bare), pinned=[owner, lead])
    add("good-the-pin-is-the-named-key", call(lead, first), pinned=[owner, lead])
    add("no-field-and-no-pin", call(lead, bare))
    add("the-pin-is-another-key", call(lead, first), pinned=[owner, lead.forged()])
    fake = lead.forged()
    add("a-call-with-another-key", call(fake, first))
    add("a-call-on-ed25519-alone", call(lead, first, both=False))
    add("a-named-key-needs-its-proof-with-the-opt-out", call(lead, first, both=False), **lax)
    add("good-no-field-and-ed25519-alone-with-the-opt-out", call(lead, bare, both=False), **lax)
    changed = copy.deepcopy(first)
    changed["credentialSubject"]["intent"][FIELD] = fake.keys
    add("the-key-in-the-grant-was-changed", call(fake, changed))
    add("a-grant-in-the-owners-name", call(fake, grant(owner.forged(), fake)))
    alone = grant(owner, lead, both=False)
    add("a-grant-on-ed25519-alone", call(lead, alone))
    # Its owner is not pinned, so the grant stands, and names nothing.
    request = _request(call(lead, alone, both=False), [owner], [], **lax)
    out.append(
        {
            "name": "good-a-grant-on-ed25519-alone-names-nothing-with-the-opt-out",
            "request": request,
            "expect": replay(request),
        }
    )
    # A job card names its owner's key too. That word counts for the card
    # alone: with no pin for the owner, the card names nobody else's key.
    body = {"title": "t", "endsIn": 3600, "lines": [{"action": "read"}]}
    card = issue(
        body,
        card_id=new_ids()["cardId"],
        store_id=new_ids()["storeId"],
        now=SIGNED_AT.strftime("%Y-%m-%dT%H:%M:%SZ"),
        owner_did=owner.did,
        agent=lead.line,
        target=TARGET,
        mldsa_public_key=owner.keys["mldsa"],
    )["intent"]
    card = signed(owner, {**card, FIELD: helper.keys}, None, True, valid_seconds=3600)
    under = {"resource": card["credentialSubject"]["intent"]["resource"], "both": False}
    request = _request(call(lead, card, **under), [owner], [], **lax)
    out.append(
        {
            "name": "good-a-card-from-an-owner-with-no-pin-names-nothing",
            "request": request,
            "expect": replay(request),
        }
    )
    add("a-card-from-a-pinned-owner-names-the-key", call(lead, card, **under), **lax)
    copied = call(lead, bare)
    link = copied["credentialSubject"]["delegationChain"][0]
    link["intent"][FIELD] = lead.keys
    add("the-copy-in-a-link-names-nothing", lead.seal(copied))

    good = lead.keys["mldsa"]
    for name, value in (
        ("empty", {}),
        ("not-an-object", good),
        ("null", {"mldsa": None}),
        ("cut", {"mldsa": good[:-8]}),
        ("the-old-text-form", {"mldsa": "z" + good[1:]}),
        ("a-list", {"mldsa": [good, good]}),
        ("one-more-member", {"mldsa": good, "other": good}),
        ("an-ed25519-key", {"ed25519": lead.did[len("did:key:") :]}),
        ("the-wrong-member", {"slhdsa128": good}),
    ):
        said = call(lead, bare)
        said["credentialSubject"]["delegationChain"][0]["parentCredential"] = _with_field(
            bare, owner, value
        )
        add(f"malformed-{name}", lead.seal(said))

    # A name the server knows, lent to a key of somebody else.
    borrowed = helper.forged()
    lent = grant(lead, borrowed, first)
    named = {"callersByName": [helper.did]}
    add("good-a-name-nobody-knows", call(borrowed, lent))
    add("a-known-name-with-a-lent-key", call(borrowed, lent), **named)
    add("good-a-known-name-and-the-roots-word", call(helper, grant(owner, helper)), **named)
    add("good-a-known-name-and-a-pin", call(helper, second), pinned=[owner, helper], **named)
    fake_root = root2.forged()
    via = grant(lead, fake_root, first)
    both_roots = [owner, root2]
    add("another-root-further-down", call(fake_root, via), roots=both_roots)
    add(
        "a-known-name-below-another-root",
        call(borrowed, grant(fake_root, borrowed, via)),
        roots=both_roots,
        **named,
    )
    add("a-known-name-in-the-middle", call(last, third), **named)
    add("good-the-first-agent-in-the-middle", call(last, third), callersByName=[lead.did])

    # Nobody told the core whom the server names: no answer that rests on it.
    not_sent = {"callersByName": None}
    add("good-names-not-sent-for-the-first-agent", call(lead, first), **not_sent)
    add("good-names-not-sent-and-a-pin", call(helper, second), pinned=[owner, helper], **not_sent)
    add("names-not-sent-further-down", call(helper, second), **not_sent)
    add("names-not-sent-for-the-middle", call(last, third), pinned=[owner, last], **not_sent)
    # With Ed25519 alone there is an answer, and it says so.
    unnamed = grant(lead, helper, grant(owner, lead, names=False), names=False, both=False)
    plain = call(helper, unnamed, both=False)
    add("good-names-not-sent-and-ed25519-alone", plain, pinned=[owner], **not_sent, **lax)
    add("good-names-sent-and-ed25519-alone", plain, pinned=[owner], **lax)
    # A key the server's resolver gave names an agent, as a pin does.
    resolved = {"resolvedKeys": {helper.did: helper.pin()["ed25519"]}}
    add("a-resolved-key-is-a-name", call(helper, second), **resolved)
    add("good-a-resolved-key-and-a-pin", call(helper, second), pinned=[owner, helper], **resolved)
    return out


def walks() -> List[Dict[str, Any]]:
    owner, lead, helper = (Party() for _ in range(3))
    fake = lead.forged()
    first = grant(owner, lead)
    out: List[Dict[str, Any]] = []

    def add(name: str, so_far: Any, held: Any, **more: Any) -> Any:
        request = {
            "fn": "noteNamedKeys",
            "named": so_far,
            "grant": held,
            "given": {},
            "requirePostQuantum": True,
            "byName": False,
            **more,
        }
        said = _corecall.call("grant_chain_rules", request)
        out.append({"name": name, "request": request, "expect": said})
        return said["ok"].get("named")

    one = add("the-first-grant", {}, first)
    part = signed(
        lead,
        {**first["credentialSubject"]["intent"], "delegatee": helper.did, FIELD: helper.keys},
        None,
        True,
    )
    add("one-more-below-it", one, part)
    add("a-name-the-server-has", one, part, byName=True)
    add("a-grant-with-no-field", {}, grant(owner, lead, names=False))
    add("a-grant-on-ed25519-alone", {}, grant(owner, lead, both=False), requirePostQuantum=False)
    add("the-given-key-is-the-named-one", {}, first, given={lead.did: lead.keys})
    add("the-given-key-is-another", {}, first, given={lead.did: fake.keys})
    add(
        "the-given-key-is-another-for-a-name", one, part, given={helper.did: fake.keys}, byName=True
    )
    return out


def fleet_options(entry: Dict[str, Any]) -> Dict[str, Any]:
    """What ``vouch.identity.fleet.verify_delegated_chain`` takes for an entry."""
    return {
        "trusted_root": entry["trustedRoot"],
        "mldsa_key_resolver": entry["mldsaKeys"].get,
        "require_post_quantum": entry["requirePostQuantum"],
        "allow_did_resolution": False,
        "replay_store": False,
    }


def replay_fleet(entry: Dict[str, Any]) -> Dict[str, Any]:
    """The Python reference's answer to a fleet entry, at the vector's time."""
    from vouch import timefmt
    from vouch.identity.fleet import verify_delegated_chain

    now = datetime.strptime(NOW, "%Y-%m-%dT%H:%M:%S%z")
    with mock.patch.object(timefmt, "resolve_now", lambda given=None, name="now": given or now):
        result = verify_delegated_chain(entry["credentials"], **fleet_options(entry))
    out = {"ok": result.ok, "reason": result.reason}
    if result.ok:
        out["keyNamedBy"] = result.leaf.key_named_by
    return out


def fleets() -> List[Dict[str, Any]]:
    owner, lead, helper = (Party() for _ in range(3))
    borrowed = helper.forged()
    out: List[Dict[str, Any]] = []

    def link(who: Party, to: Optional[Party] = None, both: bool = True) -> Dict[str, Any]:
        intent = {"action": "read", "target": TARGET, "resource": "docs/q3"}
        if to is not None:
            intent.update(delegatee=to.did, **{FIELD: to.keys})
        return signed(who, intent, None, both)

    def add(
        name: str, chain: List[Any], roots: Any = None, pinned: Any = None, pq: bool = True
    ) -> None:
        entry = {
            "name": name,
            "credentials": chain,
            "trustedRoot": {p.did: p.pin()["ed25519"] for p in roots or [owner]},
            "mldsaKeys": {p.did: p.keys["mldsa"] for p in pinned or [owner]},
            "requirePostQuantum": pq,
        }
        out.append({**entry, "expect": replay_fleet(entry)})

    first, second = link(owner, lead), link(lead, helper)
    lent = link(lead, borrowed)
    add("good-one-grant", [first, link(lead)])
    add("good-two-grants", [first, second, link(helper)])
    add("good-the-leaf-is-pinned", [first, second, link(helper)], pinned=[owner, helper])
    add("the-pin-is-another-key", [first, lent, link(borrowed)], pinned=[owner, helper])
    add("a-call-with-another-key", [first, second, link(borrowed)])
    both = [owner, helper]
    add("a-lent-key-under-a-known-name", [first, lent, link(borrowed)], roots=both)
    add("good-a-known-name-and-a-pin", [first, second, link(helper)], roots=both, pinned=both)
    add("good-the-roots-word-for-a-known-name", [link(owner, helper), link(helper)], roots=both)
    alone = link(owner, lead, both=False)
    add("a-grant-on-ed25519-alone", [alone, link(lead)])
    # Its owner is not pinned here, so the grant stands, and names nothing.
    unpinned = {"pinned": [helper], "pq": False}
    add("good-ed25519-alone-all-the-way", [alone, link(lead, both=False)], **unpinned)
    add("a-named-key-needs-its-proof", [first, link(lead, both=False)], pq=False)
    return out


def replay_guard(entry: Dict[str, Any], did_fetch: Any = None) -> Dict[str, Any]:
    """The Python guard's answer to a guard entry. ``did_fetch`` stands in for
    the fetch the entry describes."""
    from vouch import Guard
    from vouch.job import MemoryJobStore
    from vouch.did import web as did_web
    from vouch.did import webvh as did_webvh
    from vouch.did.webvh import did_webvh_to_url
    from vouch.policy import Policy
    from vouch.replay import MemoryReplayStore
    from vouch.timefmt import parse_protocol_time

    logs = {did_webvh_to_url(did): text for did, text in entry.get("logs", {}).items()}

    def fetch_log(url: str, *_: Any) -> bytes:
        if logs[url] is None:
            raise did_webvh.DIDWebVHError(did_webvh.FETCH_FAILED, "offline")
        return logs[url].encode("utf-8")

    fetched = entry.get("documents")
    if did_fetch is None and fetched is not None:

        def did_fetch(did: str) -> Any:
            return copy.deepcopy(fetched[did])

    bodies = entry.get("bodies")
    if did_fetch is None and bodies is not None:

        def did_fetch(did: str) -> Any:
            return did_web._parse_document(bodies[did].encode("utf-8"))

    guard = Guard(
        Policy.from_dict(copy.deepcopy(entry["policy"]), env={}),
        job_store=MemoryJobStore(entry["storeId"]),
        replay_store=MemoryReplayStore(),
        did_fetch=did_fetch,
        clock=lambda: parse_protocol_time(entry["now"]),
        audit=False,
    )
    with mock.patch.object(did_webvh, "_fetch_log", fetch_log):
        decision = guard.check_call(
            {name: entry[name] for name in ("action", "arguments", "credential")},
            callers_by_name=entry["callersByName"],
        )
    if not decision.allowed:
        return {"allowed": False, "reason": decision.reason}
    return {"allowed": True, "keyNamedBy": decision.passport.key_named_by}


#: When the entries of a log were written.
LOG_TIMES = ("2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z")


def web_log(agent: Party, host: str) -> Any:
    """A did:webvh log of one entry, with update key seed 1, whose document
    lists the agent's Ed25519 key alone. It is a did-webvh vector ``Log``."""
    path = os.path.join(os.path.dirname(__file__), "..", "did-webvh", "generate.py")
    spec = importlib.util.spec_from_file_location("did_webvh_vector", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    log = module.Log(f"{host}.agent.example")
    did = f"did:webvh:{{SCID}}:{log.domain}"
    state = module.document(did)
    state["verificationMethod"][0]["publicKeyMultibase"] = agent.pin(mldsa=False)["ed25519"]
    return log.create([1], LOG_TIMES[0], module.genesis([1]), state)


def guards() -> List[Dict[str, Any]]:
    owner, lead, helper = (Party() for _ in range(3))
    ids, arguments = new_ids(), {"to": "x"}
    out: List[Dict[str, Any]] = []
    body = {"title": "t", "endsIn": 3600, "lines": [{"action": "pay"}]}
    intent = issue(
        body,
        card_id=ids["cardId"],
        store_id=ids["storeId"],
        now=SIGNED_AT.strftime("%Y-%m-%dT%H:%M:%SZ"),
        owner_did=owner.did,
        agent=lead.line,
        target=TARGET,
        mldsa_public_key=owner.keys["mldsa"],
    )["intent"]
    card = signed(owner, intent, None, True, valid_seconds=3600)
    # A card made for a DID alone, as before 5.1.0, names no key.
    older = {k: v for k, v in intent.items() if k != FIELD}
    bare = signed(owner, older, None, True, valid_seconds=3600)
    job = {"action": "pay", "resource": intent["resource"]}
    under = {"action": "pay", "resource": call_resource(ids["cardId"], arguments)}
    everyone = {"did": "*", "allow": [{"action": "pay", "resource": "**"}]}

    def add(name: str, credential: Any, named: Any = (), also: Any = (), **with_: Any) -> None:
        rules = [everyone, *({**everyone, "did": who.did} for who in named)]
        # ``owner_pinned=False``: the policy holds no key of the card's owner.
        first = [owner] if with_.get("owner_pinned", True) else []
        keys = {p.did: p.pin() for p in [*first, *with_.get("pinned", ())]}
        entry = {
            "name": name,
            "policy": {
                "version": 1,
                "target": TARGET,
                "trust": {"roots": [owner.did], "keys": keys},
                "rules": rules,
                **with_.get("more", {}),
            },
            "storeId": ids["storeId"],
            "now": NOW,
            "action": "pay",
            "arguments": arguments,
            "callersByName": [who.did for who in also],
            "credential": credential,
        }
        for name_ in ("documents", "bodies", "logs"):
            if name_ in with_:
                entry[name_] = with_[name_]
        out.append({**entry, "expect": replay_guard(entry)})

    part, borrowed = grant(lead, helper, card, **job), helper.forged()

    def work() -> Any:
        return call(helper, part, **under)

    add("good-the-lead", call(lead, card, **under))
    add("good-a-helper-nobody-names", work())
    add("a-helper-with-rules-of-its-own", work(), named=[helper])
    add("a-helper-the-adapter-names", work(), also=[helper])
    add("good-the-lead-with-rules-of-its-own", call(lead, card, **under), [lead])
    add("good-a-named-helper-with-a-pin", work(), named=[helper], pinned=[helper])
    add("the-lead-with-one-signature", call(lead, card, **under, both=False))
    add("a-helper-with-one-signature", call(helper, part, **under, both=False))
    add(
        "a-grant-with-one-signature",
        call(helper, grant(lead, helper, card, both=False, **job), **under),
    )
    # Nothing names the caller's key: under a pinned owner's card its Ed25519
    # proof is checked. Not for a caller this server names, nor for a card
    # whose owner is not pinned.
    unnamed = grant(lead, helper, card, names=False, **job)
    add("good-a-grant-that-names-no-key", call(helper, unnamed, **under))
    add("a-grant-that-names-no-key-for-a-named-helper", call(helper, unnamed, **under), [helper])
    add("good-a-card-that-names-no-key", call(lead, bare, **under))
    add("a-card-that-names-no-key-and-no-pin", call(lead, bare, **under), owner_pinned=False)
    add("good-a-card-that-names-no-key-and-a-pin", call(lead, bare, **under), pinned=[lead])
    add("a-card-with-a-key-added-on-the-way", call(lead, {**card, "proof": bare["proof"]}, **under))
    add("a-call-with-a-key-of-its-own", call(borrowed, part, **under))
    # A card that names no key of the lead: its grant counts on Ed25519 alone.
    # The key it names for the helper is asked for all the same, and so on
    # down the chain.
    below = grant(lead, helper, bare, **job)
    add("good-a-helper-named-below-a-bare-card", call(helper, below, **under))
    add(
        "a-helper-named-below-a-bare-card-with-one-signature",
        call(helper, below, **under, both=False),
    )
    add("a-helper-named-below-a-bare-card-with-another-key", call(borrowed, below, **under))
    add("a-named-helper-below-a-bare-card", call(helper, below, **under), [helper])
    below = grant(lead, helper, bare, both=False, **job)
    add("good-a-helper-named-on-ed25519-alone", call(helper, below, **under))
    add(
        "a-helper-named-on-ed25519-alone-with-one-signature",
        call(helper, below, **under, both=False),
    )
    last = Party()
    below = grant(helper, last, grant(lead, helper, bare, **job), **job)
    add("good-a-second-helper-named-below-a-bare-card", call(last, below, **under))
    add(
        "a-second-helper-named-below-a-bare-card-with-one-signature",
        call(last, below, **under, both=False),
    )
    below = grant(helper, last, grant(lead, helper, bare, **job), both=False, **job)
    add("a-helper-named-below-a-bare-card-grants-with-one-signature", call(last, below, **under))
    # An agent that publishes its keys in a DID document, which this server
    # does not get: only a pin with both keys will do.
    web = lead.on_the_web("did:web:agent.example")
    away = {"more": {"network": {"didResolution": False}}}
    for_web = signed(owner, {**older, "delegatee": web.did}, None, True, valid_seconds=3600)
    half = {**away["more"], "trust": {"roots": [owner.did], "keys": {}}}
    half["trust"]["keys"] = {owner.did: owner.pin(), web.did: web.pin(mldsa=False)}
    made_both = call(web, for_web, **under)
    for name, both in (("", True), ("-and-one-signature", False)):
        made = call(web, for_web, **under, both=both)
        add(f"a-did-document-that-is-not-there{name}", made, more=half)
    add("good-a-did-document-that-is-not-there-and-both-pins", made_both, pinned=[web], **away)
    below = grant(web, helper, for_web, **job)
    add("a-grant-whose-did-document-is-not-there", call(helper, below, **under), more=half)
    below = call(helper, below, **under)
    add("good-a-grant-whose-did-document-is-not-there-and-both-pins", below, pinned=[web], **away)
    # The fetch gives an answer. Only the agent's own document counts.
    method = {
        "id": f"{web.did}#key-1",
        "type": "Multikey",
        "controller": web.did,
        "publicKeyMultibase": web.pin(mldsa=False)["ed25519"],
    }
    own = {
        "id": web.did,
        "verificationMethod": [method],
        "assertionMethod": [method["id"]],
    }
    answers = {
        "that-is-an-empty-object": {},
        "of-another-did": {**own, "id": "did:web:other.example"},
        "that-is-not-an-object": [own],
        "without-an-id": {k: v for k, v in own.items() if k != "id"},
    }
    halves = {"more": {"trust": half["trust"]}}
    sent = {name: {"documents": {web.did: answer}} for name, answer in answers.items()}
    sent["that-is-an-empty-body"] = {"bodies": {web.did: ""}}
    sent["that-is-not-json"] = {"bodies": {web.did: "<html></html>"}}
    for name, given in sent.items():
        add(f"a-did-document-{name}", made_both, **halves, **given)
        add(f"a-grant-with-a-did-document-{name}", below, **halves, **given)
        # Something is wrong there, so both pins do not help.
        add(f"a-did-document-{name}-and-both-pins", made_both, pinned=[web], **given)
        add(f"a-grant-with-a-did-document-{name}-and-both-pins", below, pinned=[web], **given)
    given = {"documents": {web.did: own}}
    made = call(web, for_web, **under)
    add("good-a-did-document-that-names-no-second-key", made, **halves, **given)
    made = call(helper, grant(web, helper, for_web, **job), **under)
    add("good-a-grant-with-a-did-document-that-names-no-second-key", made, **halves, **given)
    # A did:webvh agent: its log comes and is refused, or does not come.
    good = web_log(lead, "good")
    ended = web_log(lead, "ended")
    ended.update([1], LOG_TIMES[1], {"updateKeys": [], "deactivated": True})
    chained = web_log(lead, "chained")
    chained.update([1], LOG_TIMES[1], {}, predecessor=f"1-{'1' * 46}")
    forged = web_log(lead, "forged")
    forged.update([2], LOG_TIMES[1], {})
    empty = web_log(lead, "empty")
    offline = web_log(lead, "offline")
    for name, log, text in (
        ("that-is-good", good, good.text()),
        ("that-is-deactivated", ended, ended.text()),
        ("with-a-broken-hash-chain", chained, chained.text()),
        ("with-a-bad-entry-signature", forged, forged.text()),
        ("that-is-an-empty-body", empty, ""),
        ("that-does-not-come", offline, None),
    ):
        there = lead.on_the_web(log.did)
        for_log = signed(owner, {**older, "delegatee": log.did}, None, True, valid_seconds=3600)
        part_ = grant(there, helper, for_log, **job)
        given = {"logs": {log.did: text}}
        one = {owner.did: owner.pin(), log.did: there.pin(mldsa=False)}
        one_pin = {"more": {"trust": {"roots": [owner.did], "keys": one}}}
        passes = {"": log is good, "-and-both-pins": log in (good, offline)}
        for pins, with_pins in (("", one_pin), ("-and-both-pins", {"pinned": [there]})):
            say = ("good-" if passes[pins] else "") + "{}-did-log-" + name + pins
            add(say.format("a"), call(there, for_log, **under), **with_pins, **given)
            add(say.format("a-grant-with-a"), call(helper, part_, **under), **with_pins, **given)
    # One signature is enough where no grant names a key: under a pinned
    # owner's card, or where the policy says so.
    lax = {"credential": {"requirePostQuantum": False}}
    plain = grant(lead, helper, bare, names=False, both=False, **job)

    def alone() -> Any:
        return call(helper, plain, **under, both=False)

    add("good-one-signature-each", alone())
    add("one-signature-each-and-no-pin", alone(), owner_pinned=False)
    add("good-one-signature-each-where-the-policy-says-so", alone(), more=lax)
    add(
        "a-named-key-needs-its-proof-all-the-same",
        call(helper, part, **under, both=False),
        more=lax,
    )
    return out


def replay_webhook(entry: Dict[str, Any]) -> Dict[str, Any]:
    """The Python webhook's answer to a webhook entry."""
    from vouch import Guard
    from vouch.guard.hasura import HasuraWebhook, RoleMapping
    from vouch.policy import Policy
    from vouch.timefmt import parse_protocol_time

    guard = Guard(
        Policy.from_dict(copy.deepcopy(entry["policy"]), env={}),
        clock=lambda: parse_protocol_time(entry["now"]),
        audit=False,
    )
    roles = RoleMapping(did_roles=entry["roles"]["didRoles"])
    webhook = HasuraWebhook(guard, resource=entry["resource"], roles=roles)
    allowed, body = webhook.authenticate(dict(entry["headers"]))
    return {"allowed": allowed, "role": body["X-Hasura-Role"] if allowed else None}


def webhooks() -> List[Dict[str, Any]]:
    owner, lead, known = (Party() for _ in range(3))
    graph = {"action": "hasura.request", "resource": "https://api.acme.example/v1/graphql"}
    first = grant(owner, lead, **graph)
    out: List[Dict[str, Any]] = []

    def add(name: str, credential: Any, *with_role: Party, pinned: Any = ()) -> None:
        entry = {
            "name": name,
            "policy": {
                "version": 1,
                "target": TARGET,
                "trust": {
                    "roots": [owner.did],
                    "keys": {p.did: p.pin() for p in [owner, *pinned]},
                },
                "rules": [{"did": "*", "allow": [graph]}],
            },
            "now": NOW,
            "resource": graph["resource"],
            "roles": {"didRoles": {who.did: "admin" for who in with_role}},
            "headers": [["Vouch-Credential", json.dumps(credential, separators=(",", ":"))]],
        }
        out.append({**entry, "expect": replay_webhook(entry)})

    # The lead lends a key of its own for a DID that has a role here.
    borrowed = known.forged()
    lent, own = grant(lead, borrowed, first, **graph), grant(lead, known, first, **graph)

    def asked(who: Party, held: Any) -> Any:
        return call(who, held, **graph)

    add("a-lent-key-for-a-did-with-a-role", asked(borrowed, lent), known)
    add("a-lent-key-for-a-did-with-a-role-and-a-pin", asked(borrowed, lent), known, pinned=[known])
    add("a-did-with-a-role-and-no-pin", asked(known, own), known)
    add("good-a-did-with-a-role-and-a-pin", asked(known, own), known, pinned=[known])
    add("good-a-role-for-somebody-else", asked(known, own), lead)
    add("good-the-roots-word-for-a-did-with-a-role", call(lead, first, **graph), lead)
    return out


def tiers() -> List[Dict[str, Any]]:
    lead, helper = "did:web:lead.example", "did:web:helper.example"

    def block(did: str, tier: Any, resource: str = "**") -> Dict[str, Any]:
        entry = {"action": "*", "target": TARGET, "resource": resource, "tier": tier}
        return {"did": did, "allow": [entry]}

    out = []
    for name, blocks, own, chain in (
        ("nobody-above-has-a-block", [], "routine", [lead]),
        ("one-above-is-stricter", [block(lead, "critical")], "routine", [lead, helper]),
        ("the-caller-is-stricter", [block(lead, "sensitive")], "critical", [lead]),
        ("no-tier-of-its-own", [block(lead, None)], None, [lead]),
        ("the-default-is-stricter-than-the-callers", [block(lead, None)], "routine", [lead]),
        ("a-block-for-another-resource", [block(lead, "critical", "ledger/**")], "routine", [lead]),
        (
            "the-first-entry-that-fits",
            [block(lead, "routine"), block(lead, "critical")],
            "routine",
            [lead],
        ),
        ("a-block-of-nobody-in-the-chain", [block(lead, "critical")], "routine", [helper]),
        ("the-star-block-says-nothing", [block("*", "critical")], "routine", ["*", lead]),
    ):
        request = {
            "fn": "strictestTier",
            "blocks": blocks,
            "own": own,
            "action": "read",
            "target": TARGET,
            "resource": "docs/q3",
            "chain": chain,
            "default": "sensitive",
        }
        tier = _corecall.call("policy_rules", request)["tier"]
        out.append({"name": name, "request": request, "tier": tier})
    return out


def lines() -> List[Dict[str, Any]]:
    small, big, two = Party(), Party(65), Party(slhdsa128=True)
    out: List[Dict[str, Any]] = []
    web = "did:web:agents.example.com"
    keys = small.keys["mldsa"]
    for name, text in (
        ("ml-dsa-44", small.line),
        ("ml-dsa-65", big.line),
        ("two-keys", two.line),
        ("the-did-alone", small.did),
        ("a-did-web", web),
        ("spaces-around", f"  {small.line}\n"),
        ("cut", small.line[:-8]),
        ("no-key", f"{small.did}="),
        ("no-did", f"={keys}"),
        ("two-dids", f"{small.did}={big.did}"),
        ("two-of-one-kind", f"{small.line},{keys}"),
        ("a-did-web-with-a-key", f"{web}={keys}"),
        ("not-a-did", "agents.example.com"),
    ):
        try:
            did, named = read_agent_line(text)
            read: Optional[Any] = {"did": did, "delegateeKeys": named}
        except ValueError:
            read = None
        out.append({"name": name, "text": text, "read": read})
    return out


def names() -> List[Dict[str, Any]]:
    policy = {
        "trust": {
            "roots": ["did:web:acme.example"],
            "issuers": ["did:web:partner.example"],
            "keys": {"did:web:pinned.example": "z6MkixnWTestKeyIsNotReadHere"},
        },
        "heartbeat": {"vitals": ["did:web:vitals.example"]},
        "rules": [
            {"did": "*", "allow": []},
            {"did": "did:web:payer.example", "allow": []},
        ],
    }
    off = {**policy, "credential": {"requirePostQuantum": False}}
    named = {"requireSuites": ["mldsa65-jcs-2024"], "requirePostQuantum": False}
    out = []
    for name, document, also in (
        ("every-part", policy, []),
        ("with-an-adapters-own", policy, ["did:web:admin.example", "did:web:acme.example"]),
        ("no-post-quantum-asked-for", off, ["did:web:admin.example"]),
        ("a-suite-asked-for", {**policy, "credential": named}, []),
        ("nobody", {"trust": {}}, []),
    ):
        request = {"fn": "callersByName", "document": document, "also": also}
        dids = _corecall.call("policy_rules", request)["dids"]
        out.append({"name": name, "document": document, "also": also, "dids": dids})
    return out


def intent_of(credential: Any) -> Any:
    return credential["credentialSubject"]["intent"]


def replay_vitals_keys(request: Dict[str, Any]) -> Dict[str, Any]:
    """The core's answer to a vitals key entry, or ``{"error": true}``."""
    from vouch.job import vitals_keys as ask

    try:
        return ask(
            request["card"],
            owner_mldsa=request["ownerMldsaPublicKey"],
            given=request["given"],
        )
    except ValueError:
        return {"error": True}


def vitals_keys() -> List[Dict[str, Any]]:
    owner, lead, service = Party(), Party(), Party(slhdsa128=True)
    other = service.forged().keys["mldsa"]
    ids = new_ids()
    out: List[Dict[str, Any]] = []
    named = {"mldsa": service.keys["mldsa"]}

    def card(
        vitals: Optional[str], both: bool = True, counted: Any = None, own: bool = True
    ) -> Any:
        body: Dict[str, Any] = {"title": "t", "endsIn": 3600, "lines": [{"action": "pay"}]}
        if vitals is not None:
            body["vitals"] = vitals
        intent = issue(
            body,
            card_id=ids["cardId"],
            store_id=ids["storeId"],
            now=SIGNED_AT.strftime("%Y-%m-%dT%H:%M:%SZ"),
            owner_did=owner.did,
            agent=lead.line,
            target=TARGET,
            mldsa_public_key=owner.keys["mldsa"] if own else None,
        )["intent"]
        if counted is None:
            return signed(owner, intent, None, both, valid_seconds=3600)
        # What no signer of ours would sign.
        made = signed(owner, intent, None, both, valid_seconds=3600)
        intent_of(made)["policy"]["job"]["countedAt"] = counted
        return owner.seal(made, both)

    def add(
        name: str, of: Any, known: Optional[str] = owner.keys["mldsa"], given: Any = None
    ) -> None:
        request = {"fn": "job.vitalsKeys", "card": of, "ownerMldsaPublicKey": known, "given": given}
        out.append({"name": name, "request": request, "expect": replay_vitals_keys(request)})

    line = f"{service.did}={named['mldsa']}"
    good = card(line)
    add("the-card-names-the-key", good)
    add("the-card-names-both-kinds", card(service.line))
    add("the-server-has-no-key-for-the-owner", good, known=None)
    add("the-server-has-another-key-for-the-owner", good, known=lead.keys["mldsa"])
    add("the-server-has-the-same-key-for-the-service", good, given=named)
    add("the-server-has-another-key-for-the-service", good, given={"mldsa": other})
    add("another-key-on-a-card-whose-owner-is-not-known", good, known=None, given={"mldsa": other})
    slh = {"slhdsa128": service.keys["slhdsa128"]}
    add("one-key-from-the-server-and-one-from-the-card", good, given=slh)
    add("a-card-with-one-signature", card(line, both=False, own=False))
    add("a-card-that-names-no-key", card(service.did))
    add("a-card-that-names-no-key-and-a-given-one", card(service.did), given=named)
    add("a-card-that-names-no-owner-key", card(line, own=False))
    add("a-did-web-service", card("did:web:vitals.example.com"), given=named)
    add("a-card-counted-at-a-store", card(None))
    # The lead's own grant, with a card of its own making put in it.
    below = grant(lead, Party(), good, action="pay", resource=intent_of(good)["resource"])[-1]
    intent_of(below)["policy"] = copy.deepcopy(intent_of(good)["policy"])
    add("a-grant-below-the-card", lead.seal(below), known=lead.keys["mldsa"])
    # A card that says this is refused as a whole.
    at = {"vitals": service.did}
    add(
        "a-key-of-the-wrong-kind",
        card(line, counted={**at, "vitalsKeys": {"mldsa": slh["slhdsa128"]}}),
    )
    add("a-key-of-no-kind", card(line, counted={**at, "vitalsKeys": {}}))
    add("a-member-nobody-knows", card(line, counted={**at, "vitalsKeys": {**named, "more": "x"}}))
    add("a-key-beside-a-store", card(None, counted={"store": ids["storeId"], "vitalsKeys": named}))
    web = {"vitals": "did:web:vitals.example.com", "vitalsKeys": named}
    add("a-key-for-a-did-web-service", card(None, counted=web))
    return out


def main() -> None:
    Party.created = SIGNED_AT
    vector = {
        "description": "Grants that name the post-quantum keys of the agent they are for. "
        "Written by test-vectors/delegatee-keys/generate.py.",
        "cases": cases(),
        "lines": lines(),
        "names": names(),
        "walks": walks(),
        "fleets": fleets(),
        "guards": guards(),
        "webhooks": webhooks(),
        "vitalsKeys": vitals_keys(),
        "tiers": tiers(),
    }
    for case in sum((vector[of] for of in ("cases", "fleets", "guards", "webhooks")), []):
        good = case["name"].startswith("good-")
        said = case["expect"]
        if (said.get("valid", said.get("ok", said.get("allowed"))) is True) is not good:
            raise SystemExit(f"{case['name']}: {said}")
    with open(os.path.join(HERE, "vector.json"), "w", encoding="utf-8") as f:
        json.dump(vector, f, indent=1)
        f.write("\n")


if __name__ == "__main__":
    main()
