"""A freeze that was lifted still lets the vitals service start again.

By default an owner signs with two proofs, Ed25519 and ML-DSA. The word that
lifts a job pass freeze is kept in the freeze file and checked again at each
start, with the owner's keys. A word that does not check out any more leaves
the agent frozen, and the vitals service starts. These tests run with the real
defaults.
"""

from __future__ import annotations

import base64
import copy
import logging
from typing import Any, Dict, Optional

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from test_vitals_cli_card import (  # noqa: E402,F401
    TARGET,
    Service,
    _beat,
    _body,
    _call,
    _guard,
    home,
)

from vouch import AgentIdentity  # noqa: E402
from vouch.heartbeat.job_freezes import (  # noqa: E402
    UNFREEZE_ACTION,
    FreezeChanged,
    JobFreezes,
    proof_digest,
)
from vouch.heartbeat.session import HeartbeatSession  # noqa: E402
from vouch.job._rules import issue_card, new_ids  # noqa: E402
from vouch.job.vitals import MOST_TIMEOUT, VitalsJobStore  # noqa: E402

pytestmark = pytest.mark.post_quantum_default


def _second_holder(lead: Any, url: str, vitals: str, follow: str) -> None:
    import httpx

    copied = HeartbeatSession(lead, audience=vitals, job_key=True)
    copied.follow(follow)
    body = copied.build_request().to_dict()
    assert httpx.post(f"{url}/heartbeat", json=body, timeout=20).status_code == 200


def test_the_vitals_service_starts_again_after_a_freeze_and_an_unfreeze(home):  # noqa: F811
    from vouch.heartbeat import _beats

    owner, lead = AgentIdentity(persist=False), AgentIdentity(persist=False)
    pin = owner.signer.public_key_mldsa_multikey()
    service = Service(home, owner.did, pin, lead)
    try:
        vitals = service.start()["vitals"]
        card = issue_card(owner, lead, _body(vitals), store_id=new_ids()["storeId"], target=TARGET)
        _beat(lead, service, card)
        guard = _guard(owner, service, card)
        assert _call(guard, lead, card, "crm_lookup", customer_id="C1").allowed
        first = _beats._beats[lead.did].session.session_id
        for _ in range(2):
            _second_holder(lead, service.url, vitals, first)
        # The owner's store, waiting as `vouch job unfreeze` does: the vitals
        # service writes the unfreeze to disk before it answers.
        store = VitalsJobStore.of(
            service.url, card, timeout=MOST_TIMEOUT, mldsa_key=service.said["mldsaKey"]
        )
        assert store.frozen(lead.did)["frozen"] is True
        lead.stop_heartbeats()
        service.stop()

        # With no --mldsa-key the only key for the second proof is the one the
        # card names, and that one lifts nothing.
        service.mldsa = None
        service.start()
        assert store.frozen(lead.did)["frozen"] is True
        with pytest.raises(Exception, match="not_the_owners_word|owner"):
            store.unfreeze(owner, card, lead.did)
        assert store.frozen(lead.did)["frozen"] is True
        service.stop()

        service.mldsa = pin
        service.start()
        assert store.unfreeze(owner, card, lead.did) is True
        service.stop()

        service.start()
        assert store.frozen(lead.did)["frozen"] is False
    finally:
        lead.stop_heartbeats()
        service.stop()


class Kept:
    """A freeze file with one freeze, lifted by ``word``."""

    def __init__(self, tmp_path: Any) -> None:
        self.owner = AgentIdentity(persist=False)
        self.lead = AgentIdentity(persist=False)
        self.vitals = AgentIdentity(persist=False)
        self.path = str(tmp_path / "freezes.jsonl")
        self.proof = {"kind": "two_sessions_live"}

    def open(self, **how: Any) -> JobFreezes:
        return JobFreezes(
            self.path, signer=self.vitals._signer, anchor_folder=self.path + ".store", **how
        )

    def word(self, by: Optional[Any] = None, **how: Any) -> Dict[str, Any]:
        return (by or self.owner).sign(
            action=UNFREEZE_ACTION,
            target=self.vitals.did,
            resource=f"agents/{self.lead.did}/{proof_digest(self.proof)}",
            **how,
        )

    def lifted(self, word: Dict[str, Any]) -> None:
        freezes = self.open()
        freezes.add(self.lead.did, self.proof)
        assert freezes.unfreeze(self.lead.did, word, "0" * 64, proof_digest(self.proof))

    def pins(self, of: Optional[Any] = None) -> Dict[str, Dict[str, str]]:
        return {
            self.owner.did: {
                "ed25519": self.owner.signer.get_public_key_multikey(),
                "mldsa": (of or self.owner).signer.public_key_mldsa_multikey(),
            }
        }


@pytest.fixture()
def kept(tmp_path) -> Kept:
    return Kept(tmp_path)


def test_a_word_with_both_proofs_is_read_again(kept):
    kept.lifted(kept.word())
    assert kept.lead.did not in kept.open(owner_keys=kept.pins())


def test_a_word_from_an_owner_with_no_pin_leaves_the_freeze(kept, caplog):
    kept.lifted(kept.word())
    with caplog.at_level(logging.WARNING, logger="vouch.vitals"):
        assert kept.lead.did in kept.open()
    assert "stays frozen" in caplog.text and "--mldsa-key DID=KEY" in caplog.text


def _damaged(kept: Kept, how: str) -> Dict[str, Any]:
    word, other = kept.word(), kept.word(by=AgentIdentity(persist=False))
    out = copy.deepcopy(word)
    if how == "no_mldsa":
        out["proof"] = word["proof"][0]
    elif how == "no_mldsa_in_a_list":
        out["proof"] = [word["proof"][0]]
    elif how == "no_ed25519":
        out["proof"] = [word["proof"][1]]
    elif how == "wrong_mldsa":
        value = word["proof"][1]["proofValue"]
        raw = bytearray(base64.urlsafe_b64decode(value[1:] + "=" * (-len(value[1:]) % 4)))
        raw[7] ^= 1
        text = base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode()
        out["proof"][1]["proofValue"] = "u" + text
    elif how == "foreign_mldsa":
        out["proof"][1] = other["proof"][1]
    else:
        out["proof"][0] = other["proof"][0]
    return out


@pytest.mark.parametrize(
    "how",
    [
        "no_mldsa",
        "no_mldsa_in_a_list",
        "no_ed25519",
        "wrong_mldsa",
        "foreign_mldsa",
        "foreign_ed25519",
    ],
)
def test_a_word_short_of_one_good_proof_leaves_the_freeze(kept, how):
    kept.lifted(_damaged(kept, how))
    assert kept.lead.did in kept.open(owner_keys=kept.pins())


def test_after_the_owner_changed_its_key_the_freeze_stays_and_can_be_lifted_again(kept):
    kept.lifted(kept.word())
    new = Kept.__new__(Kept)
    new.owner = AgentIdentity(persist=False)
    changed = {
        kept.owner.did: dict(
            kept.pins()[kept.owner.did], mldsa=new.owner.signer.public_key_mldsa_multikey()
        )
    }
    freezes = kept.open(owner_keys=changed)
    assert freezes.proof(kept.lead.did) == kept.proof
    old = kept.word()
    again = dict(old, id="urn:uuid:again")
    assert freezes.unfreeze(kept.lead.did, again, "0" * 64, proof_digest(kept.proof))
    # The file reads back under either key: each word names the one freeze.
    assert kept.lead.did in kept.open(owner_keys=changed)
    assert kept.lead.did not in kept.open(owner_keys=kept.pins())


def test_a_later_freeze_is_kept_when_an_older_word_fails(kept):
    kept.lifted(kept.word())
    freezes = kept.open(owner_keys=kept.pins())
    later = {"kind": "two_sessions_live", "n": 2}
    freezes.add(kept.lead.did, later)
    for known in ({}, {"owner_keys": kept.pins()}):
        assert kept.open(**known).proof(kept.lead.did) == later


def test_a_word_that_lifted_a_freeze_is_used_up_even_when_it_fails(kept):
    word = kept.word()
    kept.lifted(word)
    freezes = kept.open()
    assert freezes.word_used(word["id"])
    with pytest.raises(FreezeChanged):
        freezes.unfreeze(kept.lead.did, word, "0" * 64, proof_digest(kept.proof))


def test_someone_elses_word_never_lifts_it(kept):
    # The file is as the vitals service wrote it; the word is not the owner's.
    word = dict(kept.word(by=AgentIdentity(persist=False)), issuer=kept.owner.did)
    kept.lifted(word)
    for known in ({}, {"owner_keys": kept.pins()}):
        assert kept.lead.did in kept.open(**known)


def test_a_word_for_another_freeze_lifts_nothing_and_the_service_starts(kept, caplog):
    """Only this service writes the log, and signs each line, so such a line
    comes from a freeze whose own line was never saved. It lifts nothing: the
    agent stays frozen, and the log says how to lift it."""
    kept.proof, real = {"kind": "other"}, kept.proof
    word = kept.word()
    kept.proof = real
    kept.lifted(word)
    with caplog.at_level("WARNING", logger="vouch.vitals"):
        again = kept.open(owner_keys=kept.pins())
    assert kept.lead.did in again
    assert "lifts nothing" in caplog.text


def test_a_word_with_ed25519_alone_counts_from_an_owner_with_no_ml_dsa_pin(kept):
    kept.lifted(kept.word(post_quantum=False))
    assert kept.lead.did not in kept.open()
    assert kept.lead.did in kept.open(owner_keys=kept.pins())
