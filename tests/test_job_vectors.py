"""The job card vectors, read from Python: the suggester gives the same bytes
every time and in any tool order, the YAML round-trips, and the wire values
(the issued intent, the call resource, the call digest and the guard's job
step) are the ones every language gives."""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any, Dict

import pytest

from vouch.job._rules import rule
from vouch.crypto.jcs import canonicalize

VECTORS = Path(__file__).resolve().parent.parent / "test-vectors" / "job"


def _load(name: str) -> Dict[str, Any]:
    return json.loads((VECTORS / name).read_text("utf-8"))


SUGGEST = _load("suggest.json")
TEXT = _load("text.json")
WIRE = _load("wire.json")


@pytest.mark.parametrize("case", SUGGEST["cases"], ids=lambda c: c["request"]["prompt"][:40])
def test_each_prompt_gives_the_card_in_the_vector(case):
    got = rule("job.suggest", **case["request"])
    assert got["body"] == case["body"]
    assert got["why"] == case["why"]
    assert rule("job.toText", body=case["body"])["text"] == case["text"]


def test_the_suggester_gives_the_same_bytes_every_time_and_in_any_order():
    case = SUGGEST["cases"][0]
    request = case["request"]
    first = canonicalize(rule("job.suggest", **request))
    for _ in range(1000):
        assert canonicalize(rule("job.suggest", **request)) == first
    shuffler = random.Random(20261228)
    for _ in range(20):
        tools = list(request["tools"])
        shuffler.shuffle(tools)
        assert canonicalize(rule("job.suggest", **{**request, "tools": tools})) == first


@pytest.mark.parametrize("case", TEXT["cases"], ids=lambda c: c["body"]["title"][:30])
def test_the_yaml_round_trips(case):
    request = {"body": case["body"]}
    if "target" in case:
        request["target"] = case["target"]
    assert rule("job.toText", **request)["text"] == case["text"]
    assert rule("job.fromText", text=case["text"])["body"] == case["body"]


@pytest.mark.parametrize("case", TEXT["refused"], ids=lambda c: c["text"][:30])
def test_a_bad_yaml_is_refused_naming_its_line(case):
    with pytest.raises(ValueError) as caught:
        rule("job.fromText", text=case["text"])
    if "line" in case:
        assert f"line {case['line']}" in str(caught.value)


def test_the_wire_values_are_the_ones_in_the_vector():
    for case in WIRE["issue"]:
        assert rule("job.issue", **case["request"]) == case["answer"]
    for case in WIRE["callResource"]:
        got = rule("job.callResource", cardId=case["cardId"], arguments=case["arguments"])
        assert got["resource"] == case["resource"]
    for case in WIRE["callDigest"]:
        got = rule(
            "job.callDigest",
            action=case["action"],
            target=case["target"],
            resource=case["resource"],
        )
        assert got["callDigest"] == case["callDigest"]
    for case in WIRE["check"]:
        got = rule(
            "job.check", credential=case["credential"], call=case["call"], storeId=case["storeId"]
        )
        assert got == case["check"]


COUNTER = _load("counter.json")


def _play_counter(store: Any) -> None:
    """Play counter.json on ``store``: every step's answer at its time, the
    owner's approvals, the stop, and what the store holds at the end."""
    for i, step in enumerate(COUNTER["steps"]):
        for event in COUNTER["events"]:
            if event["after"] != i:
                continue
            if event["kind"] == "stop":
                store.stop()
                continue
            request = store.read()["requests"][event["n"] - 1]
            approval = rule(
                "approval.build",
                card=COUNTER["card"],
                request={k: v for k, v in request.items() if k not in ("approved", "used")},
                now=event["now"],
                seconds=event["seconds"],
                seed=event["seed"],
            )["approval"]
            store.approve(event["n"], approval, COUNTER["card"], now=event["now"])
        checked = step["check"]
        if checked["kind"] == "free":
            taken = store.free(checked)
        else:
            taken = store.take(checked, step["arguments"], step["now"])
        assert {k: v for k, v in taken.items() if k != "usedApproval"} == step["taken"], step[
            "what"
        ]
        assert rule("job.answer", check=checked, taken=taken) == step["answer"], step["what"]
    held = store.read()
    end = COUNTER["end"]
    assert held["lines"] == end["lines"]
    assert [{k: v for k, v in r.items() if k != "requestId"} for r in held["requests"]] == end[
        "requests"
    ]
    # The order a store lists its members in is its own; the family is not.
    members = sorted(held["members"], key=lambda m: m["did"])
    assert members == sorted(end["members"], key=lambda m: m["did"])
    assert rule("job.family", members=held["members"]) == end["family"]


def test_the_memory_counter_plays_the_counter_vector():
    from vouch.job import MemoryJobStore

    _play_counter(MemoryJobStore(COUNTER["storeId"]))


def test_the_file_counter_plays_the_counter_vector(tmp_path, monkeypatch):
    from vouch.job import FileJobStore

    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    _play_counter(FileJobStore(COUNTER["storeId"], folder=str(tmp_path / "store"), create=True))
