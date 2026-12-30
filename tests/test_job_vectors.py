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


@pytest.mark.parametrize("case", TEXT["named"], ids=lambda c: c["body"]["title"][:30])
def test_the_yaml_with_device_names_round_trips(case):
    request = {"body": case["body"], "names": case["names"]}
    if "target" in case:
        request["target"] = case["target"]
    assert rule("job.toText", **request)["text"] == case["text"]
    back = rule("job.fromText", text=case["text"])
    assert back["body"] == case["body"]
    assert back["names"] == case["names"]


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
                mldsaSecretKey=event["mldsaSecretKey"],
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


EDGE = _load("edge.json")


def _play_edge(make: Any) -> Dict[str, Any]:
    """Play edge.json, with ``make(store_id)`` giving each store's counter."""
    card = EDGE["card"]
    stores: Dict[str, Any] = {}

    def at(store_id: str) -> Any:
        if store_id not in stores:
            stores[store_id] = make(store_id)
        return stores[store_id]

    for i, step in enumerate(EDGE["steps"]):
        for event in EDGE["events"]:
            if event["after"] != i:
                continue
            store = at(event["store"])
            if event["kind"] == "approve":
                store.approve(event["n"], event["approval"], card, event["now"])
            else:
                store.stop(stop=event["stop"], card=event.get("card", card), now=event["now"])
        checked = rule(
            "job.check", credential=step["credential"], call=step["call"], storeId=step["store"]
        )
        assert checked == step["check"], f"step {i}: {step['what']}"
        if "refusal" in checked:
            taken: Dict[str, Any] = {"answer": "unavailable"}
        elif checked["kind"] == "free":
            taken = at(step["store"]).free(checked)
        else:
            taken = at(step["store"]).take(checked, step["call"]["arguments"], step["now"])
            taken.pop("usedApproval", None)
        assert taken == step["taken"], f"step {i}: {step['what']}"
        assert rule("job.answer", check=checked, taken=taken) == step["answer"], f"step {i}"
    for store_id in EDGE["end"]:
        at(store_id)
    return stores


def test_devices_on_their_own_play_the_edge_vector_on_memory_counters():
    from vouch.job import MemoryJobStore

    # boot "": the vector's request ids are the ones with no boot text.
    stores = _play_edge(lambda s: MemoryJobStore(s, boot=""))
    for store_id, end in EDGE["end"].items():
        got = stores[store_id].read()
        if store_id in EDGE["alone"]:
            # A device's request ids come from the request: the same here.
            assert got == end, store_id
        else:
            assert got["lines"] == end["lines"], store_id


def test_devices_on_their_own_play_the_edge_vector_on_file_counters(tmp_path):
    from vouch.job import FileJobStore

    stores = _play_edge(lambda s: FileJobStore(s, folder=str(tmp_path / s), create=True))
    for store_id, end in EDGE["end"].items():
        got = stores[store_id].read()
        assert got["lines"] == end["lines"], store_id
        assert got["stopped"] == end["stopped"], store_id
        assert got.get("stoppedCards") == end.get("stoppedCards"), store_id
        if store_id in EDGE["alone"]:
            ids = [r["requestId"] for r in got["requests"]]
            assert ids == [r["requestId"] for r in end["requests"]], store_id


def test_a_stop_file_from_anyone_but_the_owner_stops_nothing():
    from vouch.job import MemoryJobStore

    card = EDGE["card"]
    stop = next(e["stop"] for e in EDGE["events"] if e["kind"] == "stop" and "card" not in e)
    device = MemoryJobStore(EDGE["alone"][0])
    forged = json.loads(json.dumps(stop))
    forged["credentialSubject"]["job"] = "uEiAnother"
    with pytest.raises(ValueError):
        device.stop(stop=forged, card=card, now="2026-12-28T10:30:00Z")
    with pytest.raises(ValueError):
        MemoryJobStore(EDGE["other"]).stop(stop=stop, card=card, now="2026-12-28T10:30:00Z")
    assert device.read()["stopped"] is False


def asked_digest() -> str:
    return str(EDGE["steps"][0]["check"]["cardDigest"])


def _stranger_stop() -> Dict[str, Any]:
    return next(e for e in EDGE["events"] if e["kind"] == "stop" and "card" in e)


@pytest.mark.parametrize("kind", ["memory", "file"])
def test_a_strangers_stop_for_their_own_card_stops_only_that_card(kind, tmp_path):
    from vouch.job import FileJobStore, MemoryJobStore

    device_id = EDGE["alone"][0]
    if kind == "memory":
        device: Any = MemoryJobStore(device_id, boot="")
    else:
        device = FileJobStore(device_id, folder=str(tmp_path / "device"), create=True)
    event = _stranger_stop()
    # It checks out (the stranger signed their own card), and stops that card.
    device.stop(stop=event["stop"], card=event["card"], now=event["now"])
    held = device.read()
    assert held["stopped"] is False
    digest = rule("job.stopVerify", stop=event["stop"], card=event["card"], now=event["now"])
    assert held["stoppedCards"] == [digest["cardDigest"]]
    assert digest["cardDigest"] != asked_digest()
    # The owner's card still runs there: device B's free call, shown at A.
    free = next(s for s in EDGE["steps"] if s["what"] == "device B, a free line")
    checked = rule("job.check", credential=free["credential"], call=free["call"], storeId=device_id)
    assert device.free(checked) == {"answer": "allowed"}
    # Shown with the owner's card, the stranger's stop does not check out.
    with pytest.raises(ValueError):
        device.stop(stop=event["stop"], card=EDGE["card"], now=event["now"])


def test_a_memory_store_gives_each_start_its_own_request_ids():
    from vouch.job import MemoryJobStore

    asked = next(s for s in EDGE["steps"] if s["what"] == "device A asks the owner")
    checked = asked["check"]
    ids = []
    for _ in range(2):
        device = MemoryJobStore(EDGE["alone"][0])
        assert device.take(checked, asked["call"]["arguments"], asked["now"])["answer"] == (
            "need_approval"
        )
        ids.append(device.read()["requests"][0]["requestId"])
    assert ids[0] != ids[1]
    # So the owner's yes from the vector, made for a store with no boot
    # text, is no yes after a restart.
    approve = next(e for e in EDGE["events"] if e["kind"] == "approve")
    with pytest.raises(ValueError):
        device.approve(1, approve["approval"], EDGE["card"], approve["now"])


POST_QUANTUM = EDGE["postQuantum"]


@pytest.mark.parametrize("case", POST_QUANTUM["cases"], ids=lambda c: c["what"])
def test_the_post_quantum_cases_of_the_edge_vector(case):
    """Cards, yeses and stops with two proofs, Ed25519 then ML-DSA-44: each
    case gives exactly its answer, or is refused with its words."""
    request = dict(case["request"])
    name = request.pop("fn")
    if "answer" in case:
        assert rule(name, **request) == case["answer"]
    else:
        with pytest.raises(ValueError) as refused:
            rule(name, **request)
        assert case["error"] in str(refused.value)


def test_the_post_quantum_part_of_the_edge_vector_holds_every_case():
    assert len(POST_QUANTUM["cases"]) >= 20
    assert [p["cryptosuite"] for p in POST_QUANTUM["card"]["proof"]] == [
        "eddsa-jcs-2022",
        "mldsa44-jcs-2024",
    ]
