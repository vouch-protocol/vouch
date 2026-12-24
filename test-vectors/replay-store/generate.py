"""
Generate cases.json: what a replay store in memory says, one question after
another.

    PYTHONPATH=. python test-vectors/replay-store/generate.py [--check]

A store has one question, ``checkAndMark(key, expiresAt, now)``: was this key
used before? Each case starts with a new store that holds ``entries`` keys.
``says`` is its answer: ``first`` (now it is remembered), ``used``, or ``error``
(it cannot take another key, so the call is refused). Times are seconds since
1970. A key is remembered until ``expiresAt``, that moment included.

``together`` asks from many threads at one time: ``callers`` questions, with
``keys`` different keys, and how often each answer is given.

``answers`` and ``answers_together`` are also what
tests/test_guard_decision_vector.py runs.
"""

import hashlib
import json
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List

OUT = Path(__file__).resolve().parent / "cases.json"

START = 1_796_119_200  # 2026-12-01T10:00:00Z


def key(name: str) -> str:
    """A key as the guard makes one: 64 hex digits."""
    return hashlib.sha256(name.encode("utf-8")).hexdigest()


def ask(store: Any, question: Dict[str, Any]) -> str:
    from vouch.replay import NonceStoreError

    try:
        first = store.check_and_mark_sync(question["key"], question["expiresAt"], question["now"])
    except NonceStoreError:
        return "error"
    return "first" if first else "used"


def answers(case: Dict[str, Any]) -> List[str]:
    from vouch.replay import MemoryNonceTracker

    store = MemoryNonceTracker(max_size=case["entries"])
    return [ask(store, question) for question in case["steps"]]


def answers_together(case: Dict[str, Any]) -> Dict[str, int]:
    from vouch.replay import MemoryNonceTracker

    store = MemoryNonceTracker(max_size=case["entries"])
    gate = threading.Barrier(case["callers"])
    said: List[str] = []

    def one(number: int) -> None:
        name = f"together {number % case['keys']}"
        gate.wait()
        said.append(
            ask(store, {"key": key(name), "expiresAt": case["expiresAt"], "now": case["now"]})
        )

    threads = [threading.Thread(target=one, args=(n,)) for n in range(case["callers"])]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return {answer: said.count(answer) for answer in ("first", "used", "error")}


def questions() -> List[Any]:
    """(name, entries, [(key, expiresAt, now, says)]), times from START."""
    return [
        (
            "once, and again",
            10,
            [("a", 300, 0, "first"), ("a", 300, 0, "used"), ("a", 300, 299, "used")],
        ),
        (
            "two keys are apart",
            10,
            [
                ("a", 300, 0, "first"),
                ("b", 300, 0, "first"),
                ("a", 300, 1, "used"),
                ("b", 300, 1, "used"),
            ],
        ),
        (
            "remembered to its last moment, and not after",
            10,
            [("a", 300, 0, "first"), ("a", 300, 300, "used"), ("a", 300, 301, "first")],
        ),
        (
            "half a second before the end, and half a second after",
            10,
            [("a", 300.5, 0, "first"), ("a", 300.5, 300, "used"), ("a", 300.5, 301, "first")],
        ),
        (
            "a second use does not make it last longer",
            10,
            [("a", 100, 0, "first"), ("a", 900, 50, "used"), ("a", 900, 101, "first")],
        ),
        (
            "marked again after its end, it is remembered again",
            10,
            [
                ("a", 100, 0, "first"),
                ("a", 900, 101, "first"),
                ("a", 900, 102, "used"),
                ("a", 900, 900, "used"),
            ],
        ),
        (
            "a full store takes no other key, and forgets none",
            2,
            [
                ("a", 300, 0, "first"),
                ("b", 300, 0, "first"),
                ("c", 300, 1, "error"),
                ("a", 300, 2, "used"),
                ("b", 300, 2, "used"),
                ("c", 300, 3, "error"),
            ],
        ),
        (
            "a full store makes room from what has ended",
            2,
            [
                ("a", 100, 0, "first"),
                ("b", 300, 0, "first"),
                ("c", 400, 101, "first"),
                ("b", 300, 102, "used"),
                ("d", 400, 103, "error"),
            ],
        ),
        (
            "a key that ends at this moment still has its place",
            1,
            [("a", 100, 0, "first"), ("b", 300, 100, "error"), ("b", 300, 101, "first")],
        ),
        (
            "a key that was refused was not remembered",
            1,
            [("a", 100, 0, "first"), ("b", 300, 50, "error"), ("b", 300, 101, "first")],
        ),
        (
            "the one that ends first goes first",
            3,
            [
                ("late", 900, 0, "first"),
                ("soon", 100, 0, "first"),
                ("later", 950, 0, "first"),
                ("new", 900, 101, "first"),
                ("late", 900, 102, "used"),
                ("later", 950, 102, "used"),
                ("newer", 900, 102, "error"),
            ],
        ),
        (
            "the clock goes back, and nothing had ended",
            10,
            [
                ("a", 100, 0, "first"),
                ("b", 900, 50, "first"),
                ("a", 100, 10, "used"),
                ("b", 900, 10, "used"),
                ("c", 900, 10, "first"),
            ],
        ),
        (
            "a key marked again keeps its place when the store is full",
            2,
            [
                ("a", 100, 0, "first"),
                ("b", 900, 0, "first"),
                ("a", 900, 101, "first"),
                ("c", 900, 102, "error"),
                ("a", 900, 103, "used"),
                ("b", 900, 103, "used"),
            ],
        ),
    ]


#: The clock jumps ahead, and the store drops what has ended to make room. Then
#: the clock goes back. The store cannot say any more whether a dropped key was
#: used, so it gives an error, and never "first".
CLOCK_WENT_BACK = [
    (
        "the clock jumps ahead and goes back, and a dropped key comes again",
        3,
        [
            ("a", 100, 0, "first"),
            ("a2", 100, 0, "first"),
            ("b", 900, 0, "first"),
            ("c", 900, 101, "first"),
            ("a", 100, 50, "error"),
            ("a2", 100, 99, "error"),
            ("b", 900, 99, "used"),
            ("c", 900, 99, "used"),
        ],
    ),
    (
        "the clock jumps far ahead and goes back to the start",
        2,
        [
            ("a", 100, 0, "first"),
            ("b", 200, 0, "first"),
            ("c", 90_000, 86_400, "first"),
            ("a", 100, 0, "error"),
            ("b", 200, 0, "error"),
            ("c", 90_000, 0, "used"),
        ],
    ),
]
WAITING = {
    "languages": ["rust", "cpp", "dotnet", "java", "swift"],
    "why": "Python, TypeScript and Go wait for the branch fix/policy-path-and-store.",
}


def build() -> Dict[str, Any]:
    from vouch.replay import DEFAULT_MAX_LIVE_ENTRIES

    cases = []
    for name, entries, steps in questions():
        case = {
            "name": name,
            "entries": entries,
            "steps": [
                {"key": key(who), "expiresAt": START + until, "now": START + now, "says": says}
                for who, until, now, says in steps
            ],
        }
        if answers(case) != [step["says"] for step in case["steps"]]:
            raise AssertionError(f"{name}: the store says {answers(case)}")
        cases.append(case)
    for name, entries, steps in CLOCK_WENT_BACK:
        case = {
            "name": name,
            **WAITING,
            "entries": entries,
            "steps": [
                {"key": key(who), "expiresAt": START + until, "now": START + now, "says": says}
                for who, until, now, says in steps
            ],
        }
        if answers(case) == [step["says"] for step in case["steps"]]:
            raise AssertionError(f"{name}: Python gives these answers now, so take WAITING away")
        cases.append(case)
    empty = {
        "name": "an empty key is no key",
        "languages": ["python", "typescript", "rust", "cpp", "dotnet", "java", "swift"],
        "why": "The Go guard looks at the key before it asks its store.",
        "entries": 10,
        "steps": [{"key": "", "expiresAt": START + 300, "now": START, "says": "error"}],
    }
    if answers(empty) != ["error"]:
        raise AssertionError("an empty key was taken")
    cases.append(empty)
    together = []
    for name, entries, callers, keys, says in (
        ("one key from many threads", 1000, 100, 1, {"first": 1, "used": 99, "error": 0}),
        ("many keys for a few places", 10, 100, 100, {"first": 10, "used": 0, "error": 90}),
    ):
        case = {
            "name": name,
            "entries": entries,
            "callers": callers,
            "keys": keys,
            "expiresAt": START + 300,
            "now": START,
            "says": says,
        }
        if answers_together(case) != says:
            raise AssertionError(f"{name}: the store says {answers_together(case)}")
        together.append(case)
    return {
        "description": (
            "What a replay store in memory says, one question after another, from the Python "
            "store. Each case starts with a new store that can hold `entries` keys. says is first "
            "(not used before, and now remembered), used, or error (the store is full of keys "
            "that have not ended, so the call is refused). Times are seconds since 1970, and a "
            "key is remembered until expiresAt, that moment included. together asks from many "
            "threads at one time and counts the answers. defaultEntries is how many keys a store "
            "holds when nobody says."
        ),
        "version": "1.0",
        "defaultEntries": DEFAULT_MAX_LIVE_ENTRIES,
        "cases": cases,
        "together": together,
    }


def main() -> None:
    text = json.dumps(build(), indent=1, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            raise SystemExit(f"{OUT} is out of date: run this script without --check")
        print(f"{OUT}: up to date")
        return
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
