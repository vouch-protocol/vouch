"""The guide of the A2A extension (docs/interop/a2a-extension-v1.md) does what
it says: its example runs, and its JSON has the shape the code and A2A 1.0 use."""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

import pytest

from vouch import AgentIdentity, Guard
from vouch.guard._cards import read_card
from vouch.guard.a2a import DETAIL_CARD_CHANGED, check_agent_card
from vouch.integrations.a2a import A2A_EXTENSION_URI, sign_agent_card
from vouch.job import MemoryJobStore
from vouch.policy import Rules

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "interop" / "a2a-extension-v1.md"
#: Cards as A2A's own Python library writes them.
WRITTEN = json.loads((ROOT / "test-vectors/agent-card/a2a-sdk.json").read_text(encoding="utf-8"))

# Run the example as a reader does: with both signatures, the real default.
pytestmark = pytest.mark.post_quantum_default


def _blocks(language: str) -> List[str]:
    text = DOC.read_text(encoding="utf-8")
    return re.findall(rf"```{language}\n(.*?)\n```", text, flags=re.DOTALL)


@pytest.fixture(autouse=True)
def _isolated_vouch_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    monkeypatch.delenv("VOUCH_GRANT", raising=False)
    monkeypatch.chdir(tmp_path)


def test_the_guide_is_at_the_address_of_the_extension() -> None:
    assert A2A_EXTENSION_URI.endswith("/main/docs/interop/a2a-extension-v1.md")
    assert f"**Extension URI:** `{A2A_EXTENSION_URI}`" in DOC.read_text(encoding="utf-8")


def test_the_example_runs() -> None:
    (block,) = _blocks("python")
    ns: Dict[str, Any] = {}
    exec(compile(block, str(DOC), "exec"), ns, ns)

    # The card holds its credential in the extension, with both signatures.
    assert "vouchCredential" not in ns["signed_card"]
    proofs = read_card(ns["signed_card"])["credential"]["proof"]
    assert [p["cryptosuite"] for p in proofs] == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]

    # The message holds the signed call as it is, with the arguments' digest.
    message = ns["messages"][-1]
    call = message["metadata"][A2A_EXTENSION_URI]
    assert call["action"] == "look_up_customer"
    assert call["arguments"] == {"customer_id": "C2"}
    resource = call["credential"]["credentialSubject"]["intent"]["resource"]
    assert re.fullmatch(r"job:[^/]+/sha256:[0-9a-f]{64}", resource)
    proof = call["credential"]["proof"]  # one, or both, as the SDK's default is
    first = proof[0] if isinstance(proof, list) else proof
    assert first["cryptosuite"] == "eddsa-jcs-2022"


def test_the_json_examples_have_the_shape_of_the_real_ones() -> None:
    card, message = map(json.loads, _blocks("json"))
    (python,) = _blocks("python")
    ns: Dict[str, Any] = {}
    exec(compile(python, str(DOC), "exec"), ns, ns)

    assert set(card) == set(ns["signed_card"])
    assert card["supportedInterfaces"] == ns["signed_card"]["supportedInterfaces"]
    real = read_card(ns["signed_card"])["credential"]
    shown = read_card(card)["credential"]
    assert shown["type"] == real["type"]
    assert set(shown["credentialSubject"]["intent"]) == set(real["credentialSubject"]["intent"])
    assert [p["cryptosuite"] for p in shown["proof"]] == [p["cryptosuite"] for p in real["proof"]]

    # A2A 1.0: a message has an id and a role from the enum, and no "kind".
    sent = ns["messages"][0]
    assert set(message) == set(sent) and message["role"] == sent["role"] == "ROLE_USER"
    assert '"kind"' not in json.dumps(message)
    shown, real = (one["metadata"][A2A_EXTENSION_URI] for one in (message, sent))
    assert set(shown) == set(real)
    intents = [one["credential"]["credentialSubject"]["intent"] for one in (shown, real)]
    assert set(intents[0]) <= set(intents[1])


@pytest.mark.parametrize("case", WRITTEN["cases"], ids=lambda case: case["name"])
def test_sign_what_the_library_writes(case: Dict[str, Any]) -> None:
    agent = AgentIdentity(domain="agents.acme.com", persist=False)
    keys = {
        agent.did: {
            "ed25519": agent.signer.get_public_key_multikey(),
            "mldsa": agent.signer.public_key_mldsa_multikey(),
        }
    }
    rules = Rules(target="https://agents.acme.com/billing", trust={"keys": keys})
    guard = Guard(rules.allow("operate", resource="a2a:agent-card"))

    def served(signed: Dict[str, Any], after: Dict[str, Any]) -> str:
        """The text the library serves for ``signed``, from the recorded one."""
        credential = json.dumps(read_card(signed)["credential"])
        text, stand_in = json.dumps(after), json.dumps(WRITTEN["credential"])
        assert text.count(stand_in) == 1
        return text.replace(stand_in, credential)

    good = sign_agent_card(agent, case["written"])
    text = served(good, case["writtenSignedThenWritten"])
    assert json.loads(text) == good
    assert check_agent_card(guard, text).allowed
    assert check_agent_card(guard, text.encode()).allowed

    early = sign_agent_card(agent, case["card"])
    decision = check_agent_card(guard, served(early, case["cardSignedThenWritten"]))
    assert (decision.allowed, decision.detail) == (False, DETAIL_CARD_CHANGED)


def test_a_signed_card_lasts_as_the_guide_says() -> None:
    agent = AgentIdentity(domain="agents.acme.com", persist=False)

    def lasts(card: Dict[str, Any], **how: Any) -> float:
        credential = read_card(sign_agent_card(agent, card, **how))["credential"]
        since, until = (
            datetime.fromisoformat(credential[name].replace("Z", "+00:00"))
            for name in ("validFrom", "validUntil")
        )
        return (until - since).total_seconds()

    plain = {"name": "Billing agent", "url": "https://agents.acme.com/billing"}
    declares = {**plain, "capabilities": {"extensions": [{"uri": A2A_EXTENSION_URI}]}}
    assert lasts(declares) == 30 * 86400
    assert lasts(declares, valid_seconds=86400) == 86400
    assert lasts(plain) == 300


def test_the_id_of_the_task_can_be_a_signed_argument() -> None:
    owner, lead = AgentIdentity(persist=False), AgentIdentity(persist=False)
    store = MemoryJobStore()
    card = owner.job_card(
        "Add notes",
        to=lead.agent_line,
        tools=[{"name": "add_note", "arguments": ["task_id", "text"]}],
        limits="limited:\n  - add_note: { max: 2 }\n",
        target="billing",
        approve=lambda screen, body: True,
        store=store,
    )
    helper = lead.helper(actions=["add_note"], parent_credential=card)
    keys = {
        owner.did: {
            "ed25519": owner.signer.get_public_key_multikey(),
            "mldsa": owner.signer.public_key_mldsa_multikey(),
        }
    }
    rules = Rules(target="billing", trust={"roots": [owner.did], "keys": keys})
    guard = Guard(rules.allow("add_note", resource="job:*/*"), job_store=store)
    call = helper.sign_call("add_note", task_id="task-1", text="Paid")
    other = {**call, "arguments": {**call["arguments"], "task_id": "task-2"}}
    assert not guard.check_call(other).allowed
    assert guard.check_call(call).allowed
