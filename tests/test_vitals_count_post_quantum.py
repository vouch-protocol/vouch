"""The vitals counter with owners who sign with both keys, as by default.

The owner's card, yes, stop and reads carry an Ed25519 proof and an ML-DSA
proof. The counter checks the ML-DSA proof under the owner's pinned keys
(``owner_keys``, ``vouch vitals --mldsa-key``). The agents' own calls carry
both proofs too, checked under the ML-DSA keys that the card and the grants
below it name. A call with one signature counts nothing. A lead whose card
names no ML-DSA key and that signs with both keys is counted on its Ed25519
proof, and the counter's log says that its ML-DSA proof was not checked.
A card from an owner with no ML-DSA pin counts nothing, and that owner's
word is refused: an ML-DSA key the card names for itself never counts, since
someone who can forge the Ed25519 proof could name a key of their own.

Each test is adversarial: a proof taken off, a key swapped, a pin that does
not fit, a read signed with Ed25519 alone where an ML-DSA key is known.
"""

from __future__ import annotations

import contextlib
import copy
import json
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Iterator, Optional, Tuple

import _classical
import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from vouch import AgentIdentity, Guard  # noqa: E402
from vouch.crypto.data_integrity_hybrid import build_proof_set  # noqa: E402
from vouch.guard import Call  # noqa: E402
from vouch.heartbeat.vitals import HeartbeatVitals  # noqa: E402
from vouch.job import MemoryJobStore, approve_request, sign_stop  # noqa: E402
from vouch.job._rules import call_resource, issue_card, rule  # noqa: E402
from vouch.job.family import family_code_as  # noqa: E402
from vouch.job.vitals import READ_ACTION, VitalsJobStore  # noqa: E402
from vouch.policy import Rules  # noqa: E402
from vouch.replay import MemoryReplayStore  # noqa: E402
from vouch.servers.vitals.count import VitalsCounter  # noqa: E402
from vouch.servers.vitals.server import create_vitals_app  # noqa: E402

pytestmark = pytest.mark.post_quantum_default

TARGET = "acme-dev"
BODY: Dict[str, Any] = {
    "title": "Look up customers and deploy once",
    "endsIn": 3600,
    "lines": [
        {"action": "crm_lookup", "different": "customer_id", "max": 20},
        {"action": "deploy", "ask": True},
    ],
}


@pytest.fixture(autouse=True)
def _own_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    for name in ("VOUCH_GRANT", "VOUCH_KEY", "VOUCH_VITALS_COUNT_TOKEN"):
        monkeypatch.delenv(name, raising=False)


@contextlib.contextmanager
def serving(app: Any) -> Iterator[str]:
    import uvicorn

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(200):
            if server.started:
                break
            time.sleep(0.05)
        yield f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"
    finally:
        server.should_exit = True
        thread.join(10)


def post(url: str, path: str, body: Any) -> Tuple[int, Dict[str, Any]]:
    request = urllib.request.Request(
        url + path,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def pin_of(who: AgentIdentity) -> Dict[str, str]:
    signer = who.signer
    return {
        "ed25519": signer.get_public_key_multikey(),
        "mldsa": signer.public_key_mldsa_multikey(),
    }


def stripped(doc: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(doc)
    out["proof"] = doc["proof"][0]
    return out


class Job:
    """One owner, one lead, one counter, and guards set up as a swarm's."""

    def __init__(
        self,
        owner_keys: Any = "owner",
        owner: Optional[AgentIdentity] = None,
        lead: Optional[AgentIdentity] = None,
        also_pinned: Optional[AgentIdentity] = None,
        names: bool = True,
    ):
        # names=False: the card is for the lead's DID alone, and names no key.
        self.owner = owner if owner is not None else AgentIdentity(persist=False)
        self.lead = lead if lead is not None else AgentIdentity(persist=False)
        self.vitals = AgentIdentity(persist=False)
        self.store = MemoryJobStore()
        if owner_keys == "owner":
            owner_keys = {self.owner.did: pin_of(self.owner)}
        owners = [self.owner.did]
        if also_pinned is not None:  # an owner of its own cards too
            owners.append(also_pinned.did)
            owner_keys = {**owner_keys, also_pinned.did: pin_of(also_pinned)}
        self.counter = VitalsCounter(
            self.store, signer=self.vitals._signer, owners=owners, owner_keys=owner_keys
        )
        self.app = create_vitals_app(
            coordinator=HeartbeatVitals(key_resolver=lambda did: None, vitals_did=self.vitals.did),
            signer=self.vitals._signer,
            counter=self.counter,
        )
        self.card = issue_card(
            self.owner,
            self.lead if names else self.lead.did,
            BODY,
            store_id=self.store.store_id,
            target=TARGET,
        )
        self.card_id = self.card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]

    def client(self, url: str) -> VitalsJobStore:
        return VitalsJobStore(
            url,
            vitals=self.vitals.did,
            store_id=self.store.store_id,
            mldsa_key=pin_of(self.vitals)["mldsa"],
        )

    def guard(self, url: str) -> Guard:
        # The default policy, with the owner pinned with both keys.
        rules = Rules(target=TARGET, roots=[self.owner.did]).trust_key(self.owner)
        rules = rules.allow("crm_lookup", resource="job:*/*").allow("deploy", resource="job:*/*")
        return Guard(
            rules, job_store=self.client(url), replay_store=MemoryReplayStore(), audit=False
        )

    def sign(self, action: str, card: Any = None, post_quantum: bool = True, **arguments: Any):
        return self.lead.sign(
            action=action,
            target=TARGET,
            resource=call_resource(self.card_id, arguments),
            parent_credential=self.card if card is None else card,
            post_quantum=post_quantum,
        )

    def under(self, card: Dict[str, Any], action: str, **arguments: Any) -> Dict[str, Any]:
        """The lead's call with ``card`` in its chain, signed again by hand:
        an honest signer will not sign under a card whose proofs do not fit."""
        made = copy.deepcopy(self.sign(action, **arguments))
        made.pop("proof")
        made["credentialSubject"]["delegationChain"][0]["parentCredential"] = card
        signer = self.lead._signer
        made["proof"] = build_proof_set(
            made,
            ed25519_private_key=signer._raw_priv,
            ed25519_verification_method=signer.verification_method_id(),
            mldsa_secret_key=signer._mldsa_secret,
        )
        return made

    def count(self, url: str, credential: Dict[str, Any], **arguments: Any) -> int:
        body = rule("job.countRequest", credential=credential, arguments=arguments)["request"]
        return post(url, "/count", body)[0]

    def read(self, card: Optional[Dict[str, Any]] = None, **sign: Any) -> Dict[str, Any]:
        """The owner's signed read of the card's requests."""
        card_id = (card or self.card)["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
        return self.owner.signer.sign(
            action=READ_ACTION,
            target=self.vitals.did,
            resource=f"requests/{card_id}",
            valid_seconds=60,
            **sign,
        )


# --- owner_keys ---------------------------------------------------------------


def test_owner_keys_are_checked_when_the_counter_is_made():
    owner, other = AgentIdentity(persist=False), AgentIdentity(persist=False)
    vitals = AgentIdentity(persist=False)

    def made(keys: Any) -> VitalsCounter:
        return VitalsCounter(
            MemoryJobStore(), signer=vitals._signer, owners=[owner.did], owner_keys=keys
        )

    with pytest.raises(ValueError, match="not one of the owners"):
        made({other.did: pin_of(other)})
    with pytest.raises(ValueError, match="ed25519"):
        made({owner.did: {"mldsa": pin_of(owner)["mldsa"]}})
    with pytest.raises(ValueError, match="ed25519"):
        made({owner.did: {**pin_of(owner), "slhdsa": "u"}})
    with pytest.raises(ValueError, match="owner_keys for"):
        made({owner.did: {**pin_of(owner), "mldsa": "not-a-key"}})
    with pytest.raises(ValueError, match="owner_keys maps"):
        made([owner.did])
    assert made({owner.did: pin_of(owner)}).count_rules(TARGET).policy().trust.keys


# --- counting -----------------------------------------------------------------


def test_the_agents_calls_count_with_only_the_owner_pinned():
    job = Job()
    assert job.counter.count_rules(TARGET).policy().credential.require_post_quantum is True
    with serving(job.app) as url:
        guards = [job.guard(url) for _ in range(2)]
        for n in range(3):
            credential = job.sign("crm_lookup", customer_id=f"C{n}")
            decision = guards[n % 2].check(
                credential,
                Call(
                    action="crm_lookup",
                    resource=credential["credentialSubject"]["intent"]["resource"],
                    arguments={"customer_id": f"C{n}"},
                ),
            )
            assert decision.allowed, decision
    assert sum(line["n"] for line in job.store.read()["lines"]) == 3


def test_a_card_from_an_owner_with_no_ml_dsa_pin_counts_nothing(caplog):
    """Its card names the owner's ML-DSA key, but nobody pinned it: the
    keys that card names for its agents count for nothing, and its log says how to pin the owner."""
    job = Job(owner_keys=None)
    with serving(job.app) as url:
        with caplog.at_level("WARNING", logger="vouch.guard"):
            credential = job.sign("crm_lookup", customer_id="C1")
            assert job.count(url, credential, customer_id="C1") == 422
    assert sum(line["n"] for line in job.store.read()["lines"]) == 0
    lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("DENY")]
    assert any(f"pins no ML-DSA key for {job.owner.did}:" in line for line in lines)


def test_a_call_with_one_signature_counts_nothing(caplog):
    job = Job()
    helper = job.lead.helper(actions=["crm_lookup"], parent_credential=job.card)
    older = job.lead.helper(actions=["crm_lookup"], post_quantum=False)
    with serving(job.app) as url:
        with caplog.at_level("WARNING", logger="vouch.guard"):
            one = job.sign("crm_lookup", post_quantum=False, customer_id="C1")
            assert job.count(url, one, customer_id="C1") == 422
            for who, both in ((helper, False), (older, True), (older, False)):
                made = who.sign_call("crm_lookup", customer_id="C1", post_quantum=both)
                assert job.count(url, made["credential"], customer_id="C1") == 422
        made = helper.sign_call("crm_lookup", customer_id="C2")
        assert job.count(url, made["credential"], customer_id="C2") == 200


def test_an_agent_the_card_names_has_both_its_proofs_checked():
    """The card names the lead's keys, under its pinned owner: both proofs
    are checked, and a call with one of them taken off counts nothing."""
    job = Job()
    with serving(job.app) as url:
        both = job.sign("crm_lookup", post_quantum=True, customer_id="C1")
        assert isinstance(both["proof"], list)
        assert job.count(url, stripped(both), customer_id="C1") == 422
        broken = job.sign("crm_lookup", post_quantum=True, customer_id="C3")
        broken["proof"][0]["proofValue"] = both["proof"][0]["proofValue"]
        assert job.count(url, broken, customer_id="C3") == 422
        assert job.count(url, both, customer_id="C1") == 200
    assert sum(line["n"] for line in job.store.read()["lines"]) == 1


@pytest.mark.parametrize("why", ["no card", "the owner is not pinned"])
def test_an_agent_with_both_proofs_outside_a_pinned_owners_card_is_refused(why):
    job = (
        Job(owner_keys=None, names=False) if why == "the owner is not pinned" else Job(names=False)
    )
    made = job.sign("crm_lookup", post_quantum=True, customer_id="C1")
    if why == "no card":
        body = rule("job.countRequest", credential=made, arguments={"customer_id": "C1"})
        body["request"]["credential"] = job.lead.sign(
            action="crm_lookup",
            target=TARGET,
            resource=call_resource(job.card_id, {"customer_id": "C1"}),
            post_quantum=True,
        )
    with serving(job.app) as url:
        if why == "no card":
            assert post(url, "/count", body["request"])[0] == 422
        else:
            assert job.count(url, made, customer_id="C1") == 422
    assert sum(line["n"] for line in job.store.read()["lines"]) == 0


def test_an_agent_whose_ml_dsa_key_is_pinned_needs_its_ml_dsa_proof():
    lead = AgentIdentity(persist=False)
    job = Job(lead=lead, also_pinned=lead, names=False)
    with serving(job.app) as url:
        one = job.sign("crm_lookup", post_quantum=True, customer_id="C1")
        other = job.sign("crm_lookup", post_quantum=True, customer_id="C2")
        tampered = copy.deepcopy(one)
        tampered["proof"][1]["proofValue"] = other["proof"][1]["proofValue"]
        for bad in (tampered, stripped(one)):
            assert job.count(url, bad, customer_id="C1") == 422
        assert job.count(url, one, customer_id="C1") == 200
    assert sum(line["n"] for line in job.store.read()["lines"]) == 1


def test_a_card_that_names_no_key_for_its_agent_counts_nothing():
    job = Job()
    card = issue_card(job.owner, job.lead.did, BODY, store_id=job.store.store_id, target=TARGET)
    made = job.lead.sign_call("crm_lookup", parent_credential=card, customer_id="C1")
    with serving(job.app) as url:
        assert job.count(url, made["credential"], customer_id="C1") == 422
    assert sum(line["n"] for line in job.store.read()["lines"]) == 0


@pytest.mark.parametrize("pinned", [True, False], ids=["owner pinned", "key the card names"])
def test_a_card_whose_ml_dsa_proof_was_taken_off_counts_nothing(pinned):
    job = Job() if pinned else Job(owner_keys=None)
    with serving(job.app) as url:
        made = job.under(stripped(job.card), "crm_lookup", customer_id="C1")
        assert job.count(url, made, customer_id="C1") == 422
    assert sum(line["n"] for line in job.store.read()["lines"]) == 0


def test_a_counter_pinned_with_another_ml_dsa_key_counts_nothing():
    owner, stranger = AgentIdentity(persist=False), AgentIdentity(persist=False)
    wrong = {**pin_of(owner), "mldsa": pin_of(stranger)["mldsa"]}
    job = Job(owner_keys={owner.did: wrong}, owner=owner)
    with serving(job.app) as url:
        credential = job.sign("crm_lookup", customer_id="C1")
        assert job.count(url, credential, customer_id="C1") == 422
        with pytest.raises(ValueError, match="not_the_owners_read"):
            job.client(url).requests_as(job.owner, job.card)
    assert sum(line["n"] for line in job.store.read()["lines"]) == 0


def test_a_pinned_owner_whose_card_has_ed25519_alone_counts_nothing():
    """A card the owner signed before it had an ML-DSA key names none and
    carries one proof. Once the owner is pinned with an ML-DSA key, that
    key always needs its proof."""
    from vouch.keys import generate_identity

    owner = AgentIdentity.from_keypair(generate_identity(post_quantum=False))
    lead, vitals = AgentIdentity(persist=False), AgentIdentity(persist=False)
    store = MemoryJobStore()
    with pytest.MonkeyPatch.context() as classical:
        # Signed as before post-quantum was the default: Ed25519 alone.
        _classical.apply(classical)
        bare = issue_card(owner, lead.did, BODY, store_id=store.store_id, target=TARGET)
    assert isinstance(bare["proof"], dict)
    owner.add_post_quantum_key()
    counter = VitalsCounter(
        store, signer=vitals._signer, owners=[owner.did], owner_keys={owner.did: pin_of(owner)}
    )
    app = create_vitals_app(
        coordinator=HeartbeatVitals(key_resolver=lambda did: None, vitals_did=vitals.did),
        signer=vitals._signer,
        counter=counter,
    )
    card_id = bare["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
    credential = lead.sign(
        action="crm_lookup",
        target=TARGET,
        resource=call_resource(card_id, {"customer_id": "C1"}),
        parent_credential=bare,
        post_quantum=False,
    )
    body = rule("job.countRequest", credential=credential, arguments={"customer_id": "C1"})
    with serving(app) as url:
        assert post(url, "/count", body["request"])[0] == 422
    assert sum(line["n"] for line in store.read()["lines"]) == 0


# --- the owner's yes, stop and reads --------------------------------------------


def test_the_owner_reads_approves_stops_and_opens_the_family_page():
    job = Job()
    with serving(job.app) as url:
        guard = job.guard(url)
        asked = job.sign("deploy", env="prod")
        resource = asked["credentialSubject"]["intent"]["resource"]
        call = Call(action="deploy", resource=resource, arguments={"env": "prod"})
        assert guard.check(asked, call).code == "job_ask"
        client = job.client(url)
        waiting = client.requests_as(job.owner, job.card)
        assert [r["action"] for r in waiting] == ["deploy"]
        approve_request(job.owner, client, waiting[0]["n"], job.card)
        again = job.sign("deploy", env="prod")
        assert guard.check(
            again, Call(action="deploy", resource=resource, arguments={"env": "prod"})
        )
        assert family_code_as(client, job.owner, job.card)
        # A stop with its ML-DSA proof taken off is refused; the whole one stops.
        stop = sign_stop(job.owner, job.card)
        with pytest.raises(ValueError):
            client.stop(stripped(stop), job.card)
        client.stop(stop, job.card)
        late = job.sign("crm_lookup", customer_id="C1")
        call = Call(
            action="crm_lookup",
            resource=late["credentialSubject"]["intent"]["resource"],
            arguments={"customer_id": "C1"},
        )
        assert guard.check(late, call).code == "job_stopped"


def test_a_read_without_its_ml_dsa_proof_is_refused():
    job = Job()
    with serving(job.app) as url:
        for read in (stripped(job.read()), job.read(post_quantum=False)):
            status, said = post(url, "/requests", {"card": job.card, "read": read})
            assert (status, said.get("reasons")) == (403, ["not_the_owners_read"])
        status, _ = post(url, "/requests", {"card": job.card, "read": job.read()})
        assert status == 200


def family_read(job: Job) -> Dict[str, Any]:
    """The owner's signed read of the card's family."""
    from vouch.servers.vitals.family import READ_ACTION as FAMILY_READ, READ_PREFIX

    return job.owner.signer.sign(
        action=FAMILY_READ,
        target=job.vitals.did,
        resource=f"{READ_PREFIX}{job.card_id}",
        valid_seconds=60,
    )


def test_a_key_only_the_card_names_gives_no_read(caplog):
    """An owner with no ML-DSA pin: the key its card names does not count,
    even when every proof holds under it, so the owner's word is refused and
    the log prints the pin that fixes it."""
    job = Job(owner_keys=None)
    assert job.owner.did.startswith("did:key:")
    named = job.card["credentialSubject"]["intent"]["policy"]["job"]["mldsaPublicKey"]
    assert named == pin_of(job.owner)["mldsa"]
    with serving(job.app) as url:
        status, said = post(url, "/requests", {"card": job.card, "read": job.read()})
        assert (status, said.get("reasons")) == (403, ["not_the_owners_read"])
        status, said = post(url, "/family/code", {"card": job.card, "read": family_read(job)})
        assert (status, said.get("reasons")) == (403, ["not_the_owners_read"])
    assert f"vouch vitals --mldsa-key {job.owner.did}=KEY" in caplog.text


def test_a_card_naming_a_forgers_ml_dsa_key_gives_no_read():
    """Someone who can make the owner's Ed25519 signature names an ML-DSA key
    of their own in the card and signs the card and the read with both. Every
    proof holds under the keys the card names, and the read is refused."""
    job = Job(owner_keys=None)
    forger = AgentIdentity(persist=False)
    forged = copy.copy(job.owner._signer)
    forged._set_mldsa_keypair((forger._signer._mldsa_public, forger._signer._mldsa_secret))
    card = issue_card(forged, job.lead.did, BODY, store_id=job.store.store_id, target=TARGET)
    named = card["credentialSubject"]["intent"]["policy"]["job"]["mldsaPublicKey"]
    assert named == pin_of(forger)["mldsa"] != pin_of(job.owner)["mldsa"]
    card_id = card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
    read = forged.sign(
        action=READ_ACTION, target=job.vitals.did, resource=f"requests/{card_id}", valid_seconds=60
    )
    with serving(job.app) as url:
        status, said = post(url, "/requests", {"card": card, "read": read})
        assert (status, said.get("reasons")) == (403, ["not_the_owners_read"])


def test_a_read_by_someone_else_is_refused_before_any_check():
    job = Job(owner_keys=None)
    stranger = AgentIdentity(persist=False)
    read = stranger.signer.sign(
        action=READ_ACTION,
        target=job.vitals.did,
        resource=f"requests/{job.card_id}",
        valid_seconds=60,
    )
    with serving(job.app) as url:
        status, said = post(url, "/requests", {"card": job.card, "read": read})
        assert (status, said.get("reasons")) == (403, ["not_the_owners_read"])


# --- vouch vitals --counter --mldsa-key ---------------------------------------------


def test_the_command_line_pin_needs_the_counter_and_a_trusted_owner(tmp_path):
    from vouch.servers.vitals.server import VitalsSetupError, _owner_keys, _pinned_agents

    owner, other = AgentIdentity(persist=False), AgentIdentity(persist=False)
    key = pin_of(owner)["mldsa"]
    trusted = {owner.did: None}
    assert _owner_keys([f"{owner.did}={key}"], trusted) == {owner.did: pin_of(owner)}
    assert _pinned_agents([f"{owner.did}={key}"], trusted, [], False) == {}
    assert _pinned_agents([f"{other.did}={key}"], trusted, [other.did], False) == {
        other.did: {"mldsa": key}
    }
    assert _pinned_agents([f"{other.did}={key}"], trusted, [], True) == {other.did: {"mldsa": key}}
    with pytest.raises(VitalsSetupError, match="--trusted-authority"):
        _pinned_agents([f"{other.did}={key}"], trusted, [], False)
    with pytest.raises(VitalsSetupError, match="DID=KEY"):
        _owner_keys([owner.did], trusted)
    with pytest.raises(VitalsSetupError, match="twice"):
        _owner_keys([f"{owner.did}={key}", f"{owner.did}={pin_of(other)['mldsa']}"], trusted)
    with pytest.raises(VitalsSetupError, match="--mldsa-key"):
        _owner_keys([f"{owner.did}=uAAAA"], trusted)


def test_the_guard_takes_its_policys_vitals_pin_without_changing_your_store():
    """A guard counts with the ML-DSA key its policy pins for the vitals
    service, in a copy of the store: the store you gave it is left as it was,
    so a second guard with another policy never takes this one's pin."""
    owner, vitals = AgentIdentity(persist=False), AgentIdentity(persist=False)
    store = VitalsJobStore(
        "http://127.0.0.1:9",
        vitals=vitals.did,
        store_id="urn:uuid:00000000-0000-4000-8000-0000000000aa",
    )
    rules = Rules(target=TARGET, roots=[owner.did]).trust_key(owner).trust_key(vitals)
    rules = rules.allow("crm_lookup", resource="job:*/*")
    guard = Guard(rules, job_store=store, replay_store=MemoryReplayStore(), audit=False)
    assert store.mldsa_key is None
    assert guard._job_store.mldsa_key == pin_of(vitals)["mldsa"]  # noqa: SLF001
    assert guard._job_store is not store  # noqa: SLF001
    # A store that names its key keeps it, and is used as it is.
    named = VitalsJobStore(
        "http://127.0.0.1:9",
        vitals=vitals.did,
        store_id="urn:uuid:00000000-0000-4000-8000-0000000000aa",
        mldsa_key=pin_of(vitals)["mldsa"],
    )
    other = Guard(rules, job_store=named, replay_store=MemoryReplayStore(), audit=False)
    assert other._job_store is named  # noqa: SLF001
