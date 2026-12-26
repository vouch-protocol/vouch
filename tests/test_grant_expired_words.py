"""An expired grant says when it ended and what to do, and keeps its first
sentence, which programs match on."""

import time

import pytest

from vouch import Agent
from vouch.refusals import code_for

FIRST = "Delegation refused: the parent grant has expired"
ADVICE = (
    "Ask whoever gave it for a new one. To make the next one last longer, give "
    "valid_seconds (on the command line, --valid-for)."
)


def test_delegate_under_an_expired_grant_says_when_it_ended() -> None:
    owner, helper, other = (Agent(persist=False) for _ in range(3))
    scope = {"action": "read", "target": "files", "resource": "reports"}
    grant = owner.delegate(**scope, to=helper.did, valid_seconds=1)
    time.sleep(1.1)

    with pytest.raises(ValueError) as refused:
        helper.delegate(**scope, to=other.did, parent_credential=grant)

    ended = grant["validUntil"][:16].replace("T", " ")
    said = str(refused.value)
    assert said == f"{FIRST}. This permission ended at {ended} UTC. {ADVICE}"
    assert code_for(said) == "outside_validity_window"
    assert code_for(FIRST) == "outside_validity_window"
