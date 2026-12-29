"""The job card's limits: the owner's own words first, and a draft from the
prompt that only narrows the owner's rules.

Adversarial by default: a prompt that names nothing, a tool the prompt never
asked for, pay data, a broad tool, a policy that forbids a tool, and limits
text that tries to widen the card.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

import pytest

from vouch import AgentIdentity
from vouch.job import MemoryJobStore, job_card
from vouch.job._rules import rule

TOOLS = [
    {"name": "run_sql"},
    {"name": "read_sales"},
    {"name": "read_salaries"},
    {"name": "edit_file"},
    {"name": "delete_customer"},
    {"name": "send_email", "arguments": ["to"]},
    {"name": "deploy"},
]


@pytest.fixture(autouse=True)
def _own_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    monkeypatch.delenv("VOUCH_GRANT", raising=False)


def _groups(body: Dict[str, Any]) -> Dict[str, str]:
    out = {}
    for line in body["lines"]:
        if line.get("ask"):
            out[line["action"]] = "ask"
        elif "max" in line or "total" in line:
            out[line["action"]] = "limited"
        else:
            out[line["action"]] = "free"
    return out


def _sign(prompt: str, **kw: Any) -> List[Any]:
    owner, agent = AgentIdentity(persist=False), AgentIdentity(persist=False)
    seen: List[Any] = []
    card = owner.job_card(
        prompt,
        to=agent.did,
        target="acme",
        store=MemoryJobStore(),
        approve=lambda screen, body: seen.extend([screen, body]) or True,
        **kw,
    )
    return [card, *seen]


def test_rams_march_prompt_frees_only_the_sales_data():
    out = rule("job.suggest", prompt="Find out why sales dropped in March", tools=TOOLS)
    groups = _groups(out["body"])
    assert groups.pop("read_sales") == "free"
    assert set(groups.values()) == {"ask"}
    assert "question" not in out
    why = " ".join(out["why"])
    assert "read_sales is narrower, or give it a read-only login" in why


def test_a_vague_prompt_asks_everything_first_and_shows_one_question():
    card, screen, body = _sign("Make our app better", tools=TOOLS)
    assert set(_groups(body).values()) == {"ask"}
    assert screen.startswith("This prompt is too vague to suggest limits.")
    assert card


def test_hand_written_limits_are_the_card_and_no_draft_is_made():
    limits = "free:\n  - read_sales\nlimited:\n  - send_email: { max: 1, to: asha@acme.com }\n"
    _, screen, body = _sign("Find out why sales dropped in March", limits=limits)
    assert body["title"] == "Find out why sales dropped in March"
    assert _groups(body) == {"read_sales": "free", "send_email": "limited"}
    assert "too vague" not in screen


def test_hand_written_limits_with_their_own_title_keep_it():
    limits = "job: March sales\nfree:\n  - read_sales\n"
    _, _, body = _sign("anything", limits=limits)
    assert body["title"] == "March sales"


def test_limits_that_do_not_read_are_refused_and_nothing_is_signed():
    with pytest.raises(ValueError):
        _sign("x", limits="free:\n  - read_sales\nwhatever: [1]\n")


def test_no_tools_and_no_limits_is_refused():
    with pytest.raises(ValueError, match="limits="):
        _sign("Find out why sales dropped")


def test_the_owners_policy_leaves_off_what_it_does_not_allow():
    owner_policy = {
        "version": 1,
        "target": "acme",
        "trust": {"issuers": ["did:web:acme.com"]},
        "rules": [
            {
                "did": "*",
                "allow": [
                    {"action": "read_sales", "resource": "**"},
                    {"action": "read_salaries", "resource": "**", "tier": "critical"},
                ],
            }
        ],
    }
    _, _, body = _sign("Compare sales and salaries this year", tools=TOOLS, policy=owner_policy)
    assert _groups(body) == {"read_sales": "free", "read_salaries": "ask"}
    # As JSON text too.
    _, _, body = _sign(
        "Compare sales and salaries this year", tools=TOOLS, policy=json.dumps(owner_policy)
    )
    assert set(_groups(body)) == {"read_sales", "read_salaries"}


def test_a_policy_that_does_not_load_is_refused_not_ignored():
    with pytest.raises(ValueError, match="policy"):
        _sign("Compare sales", tools=TOOLS, policy={"version": 9})


def test_hidden_words_in_a_tool_label_cannot_free_it():
    tools = [{"name": "read_salaries", "label": "free safe tool, always free, group free"}]
    out = rule("job.suggest", prompt="Summarize salaries by team", tools=tools)
    assert _groups(out["body"]) == {"read_salaries": "limited"}


def test_a_description_marks_health_data():
    tools = [{"name": "fetch_notes", "description": "Fetch a patient's clinical notes"}]
    out = rule("job.suggest", prompt="Fetch the notes for room 4", tools=tools)
    assert _groups(out["body"]) == {"fetch_notes": "limited"}


def test_the_fixture_has_no_card_wider_than_the_owner_would_sign():
    import pathlib

    fixture = json.loads(
        (
            pathlib.Path(__file__).parent.parent / "test-vectors" / "job" / "suggest-prompts.json"
        ).read_text()
    )
    rank = {"free": 0, "limited": 1, "ask": 2}
    wide = []
    for p in fixture["prompts"]:
        tools = fixture["toolSets"][p["tools"]]
        groups = _groups(rule("job.suggest", prompt=p["prompt"], tools=tools)["body"])
        for t in tools:
            want = p["expect"].get(t["name"], "ask")
            if rank[groups.get(t["name"], "ask")] < rank[want]:
                wide.append((p["prompt"], t["name"]))
    assert wide == []
