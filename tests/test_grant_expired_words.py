"""An expired grant says when it ended and what to do, and keeps its first
sentence, which programs match on."""

from datetime import datetime, timezone
from unittest import mock

import pytest

from vouch import AgentIdentity, timefmt
from vouch.refusals import code_for

FIRST = "Delegation refused: the parent grant has expired"
ADVICE = (
    "Ask whoever gave it for a new one. To make the next one last longer, give "
    "valid_seconds (on the command line, --valid-for)."
)


def test_delegate_under_an_expired_grant_says_when_it_ended() -> None:
    owner, helper, other = (AgentIdentity(persist=False) for _ in range(3))
    scope = {"action": "read", "target": "files", "resource": "reports"}
    # The grant is made at a fixed time long past, so it has ended.
    made = datetime(2026, 5, 1, 10, 0, tzinfo=timezone.utc)
    with mock.patch.object(timefmt, "resolve_now", lambda now=None, name="now": now or made):
        grant = owner.delegate(**scope, to=helper.did, valid_seconds=300)

    with pytest.raises(ValueError) as refused:
        helper.delegate(**scope, to=other.did, parent_credential=grant)

    said = str(refused.value)
    assert said == f"{FIRST}. This permission ended at 2026-05-01 10:05 UTC. {ADVICE}"
    assert code_for(said) == "outside_validity_window"
    assert code_for(FIRST) == "outside_validity_window"
