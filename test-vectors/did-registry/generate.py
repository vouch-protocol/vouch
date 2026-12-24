"""
Generate the vectors for a domain's own list of revoked DIDs.

    PYTHONPATH=. python test-vectors/did-registry/generate.py [--check]

Every answer comes from ``vouch/status/registry.py``. An answer written here by
hand is one Python does not give yet: the case then says ``notYet``, and that
goes away by itself when Python gives it and this script runs again.
"""

import base64
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
from unittest import mock

HERE = Path(__file__).resolve().parent

NOW = "2026-12-01T10:01:00Z"
MOST_BYTES = 1024 * 1024
SCID = "QmRGEVPXgKfhAbXwUVVi9HvUnzoWoZRa9yqhqjMcfuPc2N"


sys.path.insert(0, str(HERE.parent / "guard-late"))

from extras_kit import guard as kit, stricter, write  # noqa: E402


# ---------------------------------------------------------------------------
# What Python answers
# ---------------------------------------------------------------------------


def address(did: Any) -> Dict[str, Any]:
    """Where the list for ``did`` is: ``ask`` with a url, ``none`` when no
    domain stands behind the DID, or ``refuse`` when it cannot be read."""
    from vouch.status.registry import HTTPRevocationStore, RevocationUnavailable

    asked: List[str] = []

    def transport(url: str, timeout: float, most: int) -> None:
        asked.append(url)

    try:
        HTTPRevocationStore(transport=transport)._answer(did, lambda: 5.0)
    except RevocationUnavailable:
        return {"answer": "refuse", "url": None}
    return {"answer": "ask", "url": asked[0]} if asked else {"answer": "none", "url": None}


def body_of(case: Dict[str, Any]) -> Optional[bytes]:
    """The bytes a case's fetch gave."""
    given = case["list"]
    raw = base64.b64decode(given["b64"]) if "b64" in given else given["text"].encode("utf-8")
    return raw.ljust(given.get("padTo", 0), b" ")


def revoked(case: Dict[str, Any]) -> Optional[bool]:
    """Whether the list says the DID is revoked, or None when it cannot say."""
    from vouch.status import registry
    from vouch.timefmt import parse_protocol_time

    def transport(url: str, timeout: float, most: int) -> Optional[bytes]:
        if case["fetched"] == "failed":
            raise ConnectionError("no answer")
        return None if case["fetched"] == "notFound" else body_of(case)

    moment = parse_protocol_time(case["now"]).timestamp()
    clock = SimpleNamespace(time=lambda: moment, monotonic=time.monotonic)
    with mock.patch.object(registry, "time", clock):
        try:
            store = registry.HTTPRevocationStore(transport=transport)
            return store._answer(case["did"], lambda: 5.0)
        except registry.RevocationUnavailable:
            return None


def together(case: Dict[str, Any]) -> Dict[str, Any]:
    """What a registry says that has a store of its own and asks the domain too."""
    from vouch.status.registry import RevocationRegistry, RevocationUnavailable

    asked: List[str] = []

    def saying(name: str) -> Any:
        def is_revoked(did: str) -> Any:
            asked.append(name)
            if case[name] is None:
                raise ConnectionError("no answer")
            return case[name]

        return SimpleNamespace(is_revoked=is_revoked)

    registry = RevocationRegistry(local_store=saying("own"), check_remote=False)
    registry._remote = saying("domain")
    try:
        says: Optional[bool] = registry._answer("did:web:agent.example", lambda: 5.0)
    except (RevocationUnavailable, ConnectionError):
        says = None
    return {"revoked": says, "asked": asked}


# ---------------------------------------------------------------------------
# The cases
# ---------------------------------------------------------------------------

AGENT = "did:web:agent.example"


def record(did: str = AGENT, **changes: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {"did": did, "revoked_at": 1796119200, "reason": "the key was lost"}
    out.update(changes)
    return {name: value for name, value in out.items() if value is not ...}


def listing(*records: Any, **more: Any) -> str:
    return json.dumps({"revocations": list(records), "updated_at": 1796119200, **more})


def at(seconds: int) -> int:
    """So many seconds after the vector's clock, in seconds since 1970."""
    return int(kit.CLOCK.timestamp()) + seconds


def addresses() -> List[Dict[str, Any]]:
    long_label = "a" * 63
    return [
        {"name": name, "did": did, **address(did)}
        for name, did in (
            ("a did:web", "did:web:agent.example"),
            (
                "a did:web with a path: its domain has the list",
                "did:web:agent.example:team:billing",
            ),
            ("a did:web with a port", "did:web:agent.example%3A8443"),
            ("a did:web with a port in small letters", "did:web:agent.example%3a8443"),
            ("a did:web with a port and a path", "did:web:agent.example%3A8443:billing"),
            ("a did:web in capital letters stays as it is written", "did:web:Agent.Example"),
            ("the longest label", f"did:web:{long_label}.example"),
            ("a did:webvh", f"did:webvh:{SCID}:agent.example"),
            (
                "a did:webvh with a port and a path",
                f"did:webvh:{SCID}:agent.example%3A8443:billing",
            ),
            ("a did:key has no domain", kit.Party(2).did),
            ("another method has no domain", "did:example:agent.example"),
            ("a text that is no DID has no domain", "agent.example"),
            ("the letters did:web in capitals are another method", "DID:WEB:agent.example"),
            ("a did:web with no host", "did:web:"),
            ("a did:web with a space in its host", "did:web:agent .example"),
            ("a did:web with a user name in its host", "did:web:good.example@agent.example"),
            ("a did:web with a slash in its host", "did:web:agent.example/other"),
            ("a did:web with a slash written as %2F", "did:web:agent.example%2Fother"),
            ("a did:web with a backslash in its host", "did:web:good.example\\agent.example"),
            ("a did:web with an empty label", "did:web:agent..example"),
            ("a did:web with a dot at its end", "did:web:agent.example."),
            ("a did:web with a label that is too long", f"did:web:{long_label}a.example"),
            ("a did:web that is an IP address", "did:web:127.0.0.1"),
            ("a did:web that is an IP address as one number", "did:web:2130706433"),
            ("a did:web that is an IPv6 address", "did:web:[::1]"),
            ("a did:web with port 0", "did:web:agent.example%3A0"),
            ("a did:web with a port that is too large", "did:web:agent.example%3A65536"),
            ("a did:web with letters that are not ASCII", "did:web:ag\u00e9nt.example"),
            ("a did:web with an empty path part", "did:web:agent.example::billing"),
            ("a did:web with two dots in its path", "did:web:agent.example:..:billing"),
            ("a did:webvh with a changed name for its log", "did:webvh:Qm123:agent.example"),
            ("a did:webvh that is an IP address", f"did:webvh:{SCID}:127.0.0.1"),
        )
    ]


def lists() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []

    def add(name: str, given: Any, *, by_hand: Any = ..., **more: Any) -> None:
        case: Dict[str, Any] = {"name": name, "did": AGENT, "fetched": "ok", "now": NOW}
        if isinstance(given, str):
            case["list"] = {"text": given}
        elif given is not None:
            case["list"] = given
        case.update(more)
        case["revoked"] = revoked(case)
        out.append(case if by_hand is ... else stricter(case, revoked=by_hand))

    good = listing(record())
    add("it is on the list", good)
    add("the list is empty", listing())
    add("another DID is on the list", listing(record("did:web:other.example")))
    add("it is the second on the list", listing(record("did:web:other.example"), record()))
    add("the domain has no list", None, fetched="notFound")
    add("the list could not be fetched", None, fetched="failed")
    add(
        "the list of a did:web with a path",
        listing(record(f"{AGENT}:billing")),
        did=f"{AGENT}:billing",
    )
    add("a longer DID on the list is another one", listing(record(f"{AGENT}:billing")))
    add("a shorter DID on the list is another one", good, did=f"{AGENT}:billing")
    add("capital letters make another DID", listing(record("did:web:Agent.example")))
    add("a space makes another DID", listing(record(f"{AGENT} ")))
    webvh = f"did:webvh:{SCID}:agent.example"
    add("a did:webvh on the list", listing(record(webvh)), did=webvh)
    add("a did:key is on no domain's list", listing(record(kit.Party(2).did)), did=kit.Party(2).did)

    # -- from when it counts
    for name, moment in (
        ("counts from a time that has passed", at(-1)),
        ("counts from this second", at(0)),
        ("counts from the next second", at(1)),
        ("counts from the start of time", 0),
        ("counts from before the start of time", -1),
    ):
        add(name, listing(record(effective_from=moment)))
    add("counts from no time in particular", listing(record(effective_from=None)))
    add(
        "half a second before it counts",
        listing(record(effective_from=at(1))),
        now="2026-12-01T10:01:00.5Z",
    )
    add("the time it was revoked does not count", listing(record(revoked_at=at(3600))))
    add(
        "on the list twice, and one counts already",
        listing(record(effective_from=at(60)), record(effective_from=at(-60))),
    )

    # -- what else a list may hold
    add("members nobody knows", listing(record(seen=1), signed_by="somebody"))
    add("everything a record can have", listing(record(revoked_by="did:web:boss.example")))
    add("no word on when the list was made", json.dumps({"revocations": [record()]}))
    add("an empty reason", listing(record(reason="")))

    # -- a list that cannot be used says nothing, also about the others on it
    other = "did:web:other.example"
    for name, broken in (
        ("a record with no DID", record(...)),
        ("a record with an empty DID", record("")),
        ("a record whose DID is a number", record(did=7)),
        ("a record with no time", record(other, revoked_at=...)),
        ("a record whose time is text", record(other, revoked_at="2026-12-01T10:00:00Z")),
        ("a record whose time is true", record(other, revoked_at=True)),
        ("a record whose time has a fraction", record(other, revoked_at=1796119200.0)),
        ("a record with no reason", record(other, reason=...)),
        ("a record whose reason is null", record(other, reason=None)),
        ("a record whose revoker is a number", record(other, revoked_by=1)),
        ("a record that counts from a text", record(other, effective_from="now")),
        ("a record that counts from false", record(other, effective_from=False)),
        ("a record that is a text", AGENT),
        ("a record that is null", None),
        ("a record that is a list", [record()]),
    ):
        add(name, listing(record(), broken))
    for name, text in (
        ("the list is not JSON", "{"),
        ("nothing at all", ""),
        ("a web page", "<!doctype html><title>Not here</title>"),
        ("the word null", "null"),
        ("the records with nothing around them", json.dumps([record()])),
        ("no revocations", "{}"),
        ("revocations is null", '{"revocations":null}'),
        ("revocations is an object", '{"revocations":{}}'),
        ("text after the end", good + "x"),
        ("a name written in capitals", json.dumps({"Revocations": [record()]})),
    ):
        add(name, text)
    add("bytes that are not UTF-8", {"b64": base64.b64encode(b'{"revocations":[]}\xff').decode()})
    add("nested 64 deep", listing(deep=json.loads("[" * 63 + "]" * 63)))
    add("nested 65 deep", listing(deep=json.loads("[" * 64 + "]" * 64)))
    add("as large as a list may be", {"text": good, "padTo": MOST_BYTES})
    add("one byte too large", {"text": good, "padTo": MOST_BYTES + 1})

    # -- a member that is there twice
    clear, named = '"revocations":[]', f'"revocations":[{json.dumps(record())}]'
    add("two lists, the last one empty", f"{{{named},{clear}}}", by_hand=None)
    add("two lists, the first one empty", f"{{{clear},{named}}}", by_hand=None)
    twice = good.replace('"did": ', f'"did": "{other}", "did": ', 1)
    add("a record with two DIDs, the last one asked about", twice, by_hand=None)
    twice = good.replace('"reason": ', f'"did": "{other}", "reason": ', 1)
    add("a record with two DIDs, the first one asked about", twice, by_hand=None)
    later = listing(record(effective_from=at(-1))).replace("}]", f', "effective_from": {at(9)}}}]')
    add("a record that counts from two times", later, by_hand=None)
    add("a number that JSON does not have", listing(n=float("nan")), by_hand=None)
    return out


def both() -> List[Dict[str, Any]]:
    out = []
    for name, own, domain in (
        ("nobody revoked it", False, False),
        ("its own store did", True, False),
        ("the domain did", False, True),
        ("its own store did, so the domain is not asked", True, None),
        ("its own store does not answer", None, False),
        ("its own store does not answer, and the domain did", None, True),
        ("the domain does not answer", False, None),
        ("its own store answers with a word", "yes", False),
        ("the domain answers with a number", False, 0),
    ):
        case = {"name": name, "own": own, "domain": domain}
        out.append({**case, **together(case)})
    return out


def build() -> Dict[str, Any]:
    return {
        "description": (
            "Where a DID's own domain says which DIDs it revoked, and what such a list says. "
            "README.md says what each member is."
        ),
        "version": "1.0",
        "maxBytes": MOST_BYTES,
        "addresses": addresses(),
        "lists": lists(),
        "together": both(),
    }


if __name__ == "__main__":
    write(HERE / "vector.json", build())
