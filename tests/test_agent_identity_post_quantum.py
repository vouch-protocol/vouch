"""AgentIdentity signs and verifies post-quantum with the keys it holds.

``sign_post_quantum`` signs with the Ed25519 key and the post-quantum keys the
identity holds, never with one made up for the call. ``add_post_quantum_key``
gives the identity a key and saves it where the identity is saved.
``from_backend`` is an identity whose Ed25519 key is held elsewhere.
"""

import copy
import functools
import json
import logging
import socket
import threading

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import vouch
from vouch import AgentIdentity, Signer, _operator_grant, generate_identity
from vouch.crypto import data_integrity_hybrid as hybrid
from vouch.crypto import multikey
from vouch.crypto.ed25519_check import small_order_encodings
from vouch.keys import (
    IdentityError,
    KeyManager,
    KeyPair,
    new_post_quantum_key,
    new_slhdsa128_key,
)
from vouch.keys.store import EncryptedFileKeyStore, MemoryKeyStore

pytest.importorskip("pqcrypto")

INTENT = {"action": "read", "target": "files", "resource": "reports/q3"}
ED = "eddsa-jcs-2022"
ML = "mldsa44-jcs-2024"
SLH = "slhdsa128-jcs-2024"
HOW = "add_post_quantum_key"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    """No name is looked up: a DID document is never fetched here."""

    def nowhere(*args, **kwargs):
        raise socket.gaierror("offline")

    monkeypatch.setattr(socket, "getaddrinfo", nowhere)
    monkeypatch.delenv("VOUCH_GRANT", raising=False)
    monkeypatch.setattr(_operator_grant, "_TOLD", set())
    monkeypatch.setattr(_operator_grant, "_LAST_NAMED", {})


def keys(*suites, domain="agent.example"):
    made = generate_identity(domain)
    if ML in suites:
        made.additional_keys.append(new_post_quantum_key())
    if SLH in suites:
        made.additional_keys.append(new_slhdsa128_key())
    return made


def suites_of(credential):
    proof = credential["proof"]
    return [p["cryptosuite"] for p in (proof if isinstance(proof, list) else [proof])]


def intent(n):
    """A new intent each time: a credential is accepted only once."""
    return dict(INTENT, resource=f"reports/{n}")


def pinned(agent, credential, **more):
    """What a verifier that was handed this identity's keys says."""
    made = agent._keypair
    ml, slh = made.mldsa_keypair(), made.slhdsa128_keypair()
    return vouch.verify(
        credential,
        public_key=agent.public_key_jwk,
        mldsa_public_key=ml[0] if ml else None,
        slhdsa128_public_key=slh[0] if slh else None,
        **more,
    )


def test_the_suite_names_are_the_verifiers():
    assert (hybrid.CRYPTOSUITE_MLDSA44, hybrid.CRYPTOSUITE_SLHDSA128) == (ML, SLH)


# ---------------------------------------------------------------------------
# sign_post_quantum
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("held", [(ML,), (ML, SLH), (SLH,)])
def test_it_signs_with_every_post_quantum_key_it_holds(held):
    agent = AgentIdentity.from_keypair(keys(*held))
    one = agent.sign_post_quantum(intent(1))
    assert suites_of(one) == [ED, *held]
    ok, passport = agent.verify(one)
    assert ok and passport.issuer == agent.did and passport.resource == "reports/1"
    # Whoever was handed its keys checks every proof.
    assert pinned(agent, agent.sign_post_quantum(intent(2)))[0]
    # The named arguments work as for sign, and the answer is plain JSON.
    named = agent.sign_post_quantum(action="read", target="files", resource="reports/3")
    assert json.loads(json.dumps(named)) == named
    assert agent.verify(json.dumps(named))[0]


def test_suites_choose_the_proofs():
    agent = AgentIdentity.from_keypair(keys(ML, SLH))
    for n, (asked, made) in enumerate(
        [([ML], [ML]), ([SLH], [SLH]), ([SLH, ML], [ML, SLH]), ((ML,), [ML])]
    ):
        signed = agent.sign_post_quantum(intent(n), suites=asked)
        assert suites_of(signed) == [ED, *made]
        # Each post-quantum key it holds needs its proof.
        assert agent.verify(signed)[0] is (made == [ML, SLH])
        # A verifier handed the keys of the proofs made accepts it.
        made_keys = {
            "mldsa_public_key": agent._keypair.mldsa_keypair()[0] if ML in made else None,
            "slhdsa128_public_key": (
                agent._keypair.slhdsa128_keypair()[0] if SLH in made else None
            ),
        }
        assert vouch.verify(
            signed, public_key=agent.public_key_jwk, replay_store=False, **made_keys
        )[0]


def _memory_store_identity(tmp_path):
    return AgentIdentity("agent.example", store=MemoryKeyStore())


def _saved_file(tmp_path, password=None):
    store = EncryptedFileKeyStore(str(tmp_path / "keys"), password)
    made = keys()
    store.save(made)
    return AgentIdentity.from_store(made.did, store)


WITHOUT_A_KEY = {
    "load": lambda tmp_path: AgentIdentity.load(keys().private_key_jwk, "did:web:agent.example"),
    "from_keypair": lambda tmp_path: AgentIdentity.from_keypair(keys()),
    "from_store": _saved_file,
}


@pytest.mark.post_quantum_default
@pytest.mark.parametrize(
    "make",
    [
        lambda tmp_path: AgentIdentity(
            "agent.example", store=EncryptedFileKeyStore(str(tmp_path / "keys"))
        ),
        lambda tmp_path: AgentIdentity(persist=False),
        _memory_store_identity,
    ],
    ids=["saved", "in memory", "in a memory store"],
)
def test_a_new_identity_signs_post_quantum_with_the_key_it_was_born_with(tmp_path, make):
    agent = make(tmp_path)
    held = agent._keypair.key_for("ML-DSA-44")
    assert held is not None
    signed = agent.sign_post_quantum(INTENT)
    assert suites_of(signed) == [ED, ML]
    assert vouch.verify(signed, public_key=agent.public_key_jwk, mldsa_public_key=held.public_key)[
        0
    ]
    assert agent.signer.public_key_mldsa_multikey() == held.public_key
    # signer.sign_post_quantum takes the same key: one path.
    assert vouch.verify(
        agent.signer.sign_post_quantum(INTENT),
        public_key=agent.public_key_jwk,
        mldsa_public_key=held.public_key,
    )[0]


@pytest.mark.parametrize("which", sorted(WITHOUT_A_KEY))
def test_without_a_key_it_refuses_and_makes_none(tmp_path, which):
    agent = WITHOUT_A_KEY[which](tmp_path)
    for suites in (None, [ML], [SLH], [ML, SLH]):
        with pytest.raises(ValueError, match=HOW) as refused:
            agent.sign_post_quantum(INTENT, suites=suites)
        assert agent.did in str(refused.value)
    assert agent._keypair.additional_keys == []
    assert getattr(agent.signer, "_mldsa_secret", None) is None
    assert agent.verify(agent.sign(INTENT))[0]


@pytest.mark.parametrize(
    ("held", "asked", "named"), [((ML,), [SLH], "SLH-DSA"), ((SLH,), [ML], "ML-DSA-44")]
)
def test_a_suite_whose_key_it_does_not_hold_is_refused(held, asked, named):
    agent = AgentIdentity.from_keypair(keys(*held))
    with pytest.raises(ValueError, match=named):
        agent.sign_post_quantum(INTENT, suites=asked)
    with pytest.raises(ValueError, match=named):
        agent.sign_post_quantum(INTENT, suites=[ML, SLH])


@pytest.mark.parametrize(
    "suites",
    [ML, ML.encode(), [], [ED], [ML, ML], ["x"], [None], [[ML]], 5, {ML: 1}, [ML.upper()]],
)
def test_suites_that_name_something_else_are_refused(suites):
    agent = AgentIdentity.from_keypair(keys(ML, SLH))
    with pytest.raises(ValueError, match="suites"):
        agent.sign_post_quantum(INTENT, suites=suites)


def test_a_changed_credential_is_not_valid():
    agent = AgentIdentity.from_keypair(keys(ML))
    signed = agent.sign_post_quantum(intent("a"))

    changed = copy.deepcopy(signed)
    changed["credentialSubject"]["intent"]["resource"] = "reports/b"
    assert not agent.verify(changed)[0]
    assert not pinned(agent, changed)[0]

    for index in range(2):
        broken = copy.deepcopy(signed)
        value = broken["proof"][index]["proofValue"]
        broken["proof"][index]["proofValue"] = value[:-3] + (
            "AAA" if value[-3:] != "AAA" else "BBB"
        )
        assert not agent.verify(broken)[0], index

    other = agent.sign_post_quantum(intent("c"))
    assert not agent.verify(dict(signed, proof=other["proof"]))[0]
    mixed = [signed["proof"][0], other["proof"][1]]
    assert not agent.verify(dict(signed, proof=mixed))[0]
    # The real one, once.
    assert agent.verify(signed)[0]
    again = agent.verify(signed)
    assert not again[0] and "already used" in again.reason


def test_a_proof_made_with_another_post_quantum_key_is_not_valid():
    """The same DID and Ed25519 key, another ML-DSA-44 key."""
    mine = keys(ML)
    agent = AgentIdentity.from_keypair(mine)
    stranger = Signer(mine.private_key_jwk, mine.did, mldsa_keypair=hybrid.generate_mldsa_keypair())
    assert not agent.verify(stranger.sign_post_quantum(intent("x")))[0]
    # And a verifier pinned to another key refuses the real one.
    other = new_post_quantum_key()
    signed = agent.sign_post_quantum(intent("y"))
    assert not vouch.verify(
        signed, public_key=agent.public_key_jwk, mldsa_public_key=other.public_key
    )[0]


def test_proofs_cut_off_are_refused_when_asked_for():
    agent = AgentIdentity.from_keypair(keys(ML, SLH))

    plain = agent.sign_post_quantum(intent("p1"))
    plain["proof"] = plain["proof"][0]
    for asked in (
        {"require_post_quantum": True},
        {"require_suites": [ML]},
        {"require_suites": [SLH]},
    ):
        assert not agent.verify(plain, **asked)[0], asked
    # A key handed over makes its proof required as well.
    held = agent._keypair.mldsa_keypair()[0]
    assert not agent.verify(plain, mldsa_public_key=held)[0]
    # On the opt-out too: its own post-quantum keys need their proofs.
    assert not agent.verify(plain)[0]
    assert not agent.verify(plain, require_post_quantum=False)[0]

    one_gone = agent.sign_post_quantum(intent("p2"))
    one_gone["proof"] = one_gone["proof"][:2]
    assert not agent.verify(one_gone, require_suites=[ML, SLH])[0]
    assert not agent.verify(one_gone, require_suites=[SLH])[0]
    # Its own SLH-DSA key needs its proof, even when only ML-DSA is asked for.
    assert not agent.verify(one_gone, require_suites=[ML])[0]
    # A verifier handed only the ML-DSA key accepts it.
    assert vouch.verify(
        one_gone, public_key=agent.public_key_jwk, mldsa_public_key=held, require_suites=[ML]
    )[0]


def test_a_key_given_to_verify_is_the_one_used():
    agent = AgentIdentity.from_keypair(keys(ML))
    other = new_post_quantum_key()
    assert not agent.verify(
        agent.sign_post_quantum(intent("g1")), mldsa_public_key=other.public_key
    )[0]
    # For a plain credential, a key given makes its proof required.
    assert not agent.verify(
        agent.sign(intent("g2")), slhdsa128_public_key=new_slhdsa128_key().public_key
    )[0]


def test_another_identitys_post_quantum_credential_is_an_answer_and_no_error():
    agent, other = (
        AgentIdentity.from_keypair(keys()),
        AgentIdentity.from_keypair(keys(ML, domain="other.example")),
    )
    signed = other.sign_post_quantum(intent("o1"))
    outcome = agent.verify(signed, public_key=other.public_key_jwk)
    assert tuple(outcome) == (False, None) and "post-quantum" in outcome.reason
    ml = other._keypair.mldsa_keypair()[0]
    assert agent.verify(signed, public_key=other.public_key_jwk, mldsa_public_key=ml)[0]


def _lying(agent, monkeypatch, make):
    real = functools.partial(Signer.sign_post_quantum, agent.signer)

    def sign_post_quantum(request, **options):
        return make(real, request, options)

    monkeypatch.setattr(agent.signer, "sign_post_quantum", sign_post_quantum)


def test_a_signer_that_lies_is_caught(monkeypatch):
    mine = keys(ML)
    agent = AgentIdentity.from_keypair(mine)
    stranger = Signer(mine.private_key_jwk, mine.did, mldsa_keypair=hybrid.generate_mldsa_keypair())

    def another_key(real, request, options):
        return stranger.sign_post_quantum(request, **options)

    def another_call(real, request, options):
        return real(dict(request, resource="reports/elsewhere"), **options)

    def plain(real, request, options):
        return agent.signer.sign(request)

    def one_proof_only(real, request, options):
        made = real(request, **dict(options, post_quantum_suites=[ML]))
        return dict(made, proof=[made["proof"][0], made["proof"][0]])

    def nothing(real, request, options):
        return None

    for make in (another_key, another_call, plain, one_proof_only, nothing):
        _lying(agent, monkeypatch, make)
        with pytest.raises(ValueError):
            agent.sign_post_quantum(intent(make.__name__))

    def fails(real, request, options):
        raise RuntimeError("the signer is down")

    _lying(agent, monkeypatch, fails)
    with pytest.raises(RuntimeError):
        agent.sign_post_quantum(INTENT)


def test_with_two_keys_a_set_without_the_second_is_refused(monkeypatch):
    agent = AgentIdentity.from_keypair(keys(ML, SLH))

    def drops_slh(real, request, options):
        return real(request, **dict(options, post_quantum_suites=[ML]))

    _lying(agent, monkeypatch, drops_slh)
    with pytest.raises(ValueError):
        agent.sign_post_quantum(intent("d1"))


def test_under_a_grant():
    owner = AgentIdentity(persist=False)
    agent = AgentIdentity.from_keypair(keys(ML, domain=None))
    grant = owner.delegate(action="read", target="files", resource="reports", to=agent.did)
    signed = agent.sign_post_quantum(intent("q1"), parent_credential=grant)
    assert suites_of(signed) == [ED, ML]
    assert signed["credentialSubject"]["delegationChain"]
    assert agent.verify(signed, trusted_root=[owner.did])[0]
    # A chain needs its root.
    assert not agent.verify(agent.sign_post_quantum(intent("q2"), parent_credential=grant))[0]
    # Outside the grant: refused, nothing signed.
    with pytest.raises(ValueError):
        agent.sign_post_quantum(dict(INTENT, resource="payroll/1"), parent_credential=grant)
    with pytest.raises(ValueError):
        agent.sign_post_quantum(dict(INTENT, action="delete"), parent_credential=grant)
    # A grant for another agent.
    for_other = owner.delegate(
        action="read", target="files", resource="reports", to=generate_identity().did
    )
    with pytest.raises(ValueError):
        agent.sign_post_quantum(intent("q3"), parent_credential=for_other)


def test_a_root_checks_work_under_its_own_post_quantum_grant():
    owner = AgentIdentity.from_keypair(keys(ML, domain=None))
    agent = AgentIdentity.from_keypair(keys(domain=None))
    grant = owner.signer.sign_post_quantum(
        dict(action="read", target="files", resource="reports/", delegatee=agent.did),
        valid_seconds=3600,
        post_quantum_suites=[ML],
    )
    assert suites_of(grant) == [ED, ML]
    done = agent.sign(intent("g1"), parent_credential=grant)
    # The owner uses the ML-DSA-44 key it holds for the grant it made.
    assert owner.verify(done, trusted_root=[owner.did]).valid
    # A changed ML-DSA-44 proof on the grant is refused.
    changed = copy.deepcopy(grant)
    value = changed["proof"][1]["proofValue"]
    changed["proof"][1]["proofValue"] = value[:-2] + ("AA" if value[-2:] != "AA" else "BB")
    under_changed = agent.sign(intent("g2"), parent_credential=changed)
    assert not owner.verify(under_changed, trusted_root=[owner.did]).valid
    # An identity that holds no ML-DSA-44 key of its own has none to give.
    stranger = AgentIdentity.from_keypair(keys(domain=None))
    assert not stranger.verify(
        agent.sign(intent("g3"), parent_credential=grant), trusted_root=[owner.did]
    ).valid


def test_under_the_grant_vouch_grant_names(monkeypatch, tmp_path):
    owner = AgentIdentity(persist=False)
    agent = AgentIdentity.from_keypair(keys(ML, domain=None))
    path = tmp_path / "grant.json"
    path.write_text(
        json.dumps(owner.delegate(action="read", target="files", resource="reports", to=agent.did))
    )
    monkeypatch.setenv("VOUCH_GRANT", str(path))
    signed = agent.sign_post_quantum(intent("v1"))
    assert signed["credentialSubject"]["delegationChain"]
    assert agent.verify(signed, trusted_root=[owner.did])[0]
    with pytest.raises(ValueError, match="VOUCH_GRANT"):
        agent.sign_post_quantum(dict(INTENT, resource="payroll/1"))
    # A grant is made with delegate(), which gives back the whole chain.
    with pytest.raises(ValueError, match="delegate"):
        agent.sign_post_quantum(dict(INTENT, delegatee=generate_identity().did))


def test_threads_sign_with_the_one_key_it_holds():
    agent = AgentIdentity.from_keypair(keys(ML))
    held = agent._keypair.mldsa_keypair()[0]
    made, errors = [], []
    ready = threading.Barrier(16)

    def sign(n):
        try:
            ready.wait(30)
            made.append(agent.sign_post_quantum(intent(f"t{n}")))
        except Exception as e:  # pragma: no cover - reported below
            errors.append(e)

    threads = [threading.Thread(target=sign, args=(n,)) for n in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(120)
    assert errors == [] and len(made) == 16
    assert len({c["id"] for c in made}) == 16
    assert agent.signer._mldsa_public == held
    assert all(agent.verify(c)[0] for c in made)


def test_one_credential_shown_to_many_threads_is_accepted_once():
    agent = AgentIdentity.from_keypair(keys(ML))
    signed = agent.sign_post_quantum(intent("once"))
    answers = []
    ready = threading.Barrier(24)

    def check():
        ready.wait(30)
        answers.append(agent.verify(signed)[0])

    threads = [threading.Thread(target=check) for _ in range(24)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(120)
    assert sorted(answers) == [False] * 23 + [True]


# ---------------------------------------------------------------------------
# add_post_quantum_key
# ---------------------------------------------------------------------------


def test_it_adds_a_key_and_signs_with_it(caplog):
    agent = AgentIdentity.from_keypair(generate_identity())
    with caplog.at_level(logging.WARNING, logger="vouch.agent"):
        public = agent.add_post_quantum_key()
    assert multikey.decode(public)[0] == "ML-DSA-44"
    assert agent.signer.public_key_mldsa_multikey() == public
    signed = agent.sign_post_quantum(intent("k1"))
    assert suites_of(signed) == [ED, ML]
    assert vouch.verify(signed, public_key=agent.public_key_jwk, mldsa_public_key=public)[0]
    assert "did:key cannot publish it" in caplog.text

    second = agent.add_post_quantum_key(SLH)
    assert multikey.decode(second)[0] == "SLH-DSA-SHA2-128s"
    assert agent.signer.public_key_slhdsa128_multikey() == second
    both = agent.sign_post_quantum(intent("k2"))
    assert suites_of(both) == [ED, ML, SLH]
    assert vouch.verify(
        both,
        public_key=agent.public_key_jwk,
        mldsa_public_key=public,
        slhdsa128_public_key=second,
    )[0]


def test_a_did_web_is_told_to_publish_it_and_sign_post_quantum(caplog):
    agent = AgentIdentity.from_keypair(keys())
    with caplog.at_level(logging.WARNING, logger="vouch.agent"):
        agent.add_post_quantum_key()
    assert "Publish it in the DID document" in caplog.text
    assert "refuse a credential without its proof" in caplog.text


def test_a_key_is_never_replaced():
    agent = AgentIdentity.from_keypair(keys())
    with pytest.raises(ValueError, match="holds no ML-DSA key yet"):
        agent.add_post_quantum_key(SLH)
    first = agent.add_post_quantum_key()
    with pytest.raises(ValueError, match="never replaced"):
        agent.add_post_quantum_key()
    slh = agent.add_post_quantum_key(SLH)
    with pytest.raises(ValueError, match="never replaced"):
        agent.add_post_quantum_key(SLH)
    rows = [(k.alg, k.public_key) for k in agent._keypair.additional_keys]
    assert rows == [("ML-DSA-44", first), ("SLH-DSA-SHA2-128s", slh)]


@pytest.mark.parametrize("suite", ["ML-DSA-44", ED, "", None, 5, [ML], ML.upper()])
def test_a_suite_that_is_not_post_quantum_is_refused(suite):
    agent = AgentIdentity.from_keypair(keys())
    with pytest.raises(ValueError, match="suite is"):
        agent.add_post_quantum_key(suite)
    assert agent._keypair.additional_keys == []


@pytest.mark.parametrize("password", [None, "correct horse"])
def test_the_key_is_saved_where_the_identity_is(tmp_path, password):
    agent = _saved_file(tmp_path, password)
    public = agent.add_post_quantum_key()
    store = EncryptedFileKeyStore(str(tmp_path / "keys"), password)
    again = AgentIdentity.from_store(agent.did, store)
    assert again._keypair.key_for("ML-DSA-44").public_key == public
    signed = again.sign_post_quantum(intent(f"s-{password}"))
    assert vouch.verify(signed, public_key=agent.public_key_jwk, mldsa_public_key=public)[0]
    # Saved with the same rules as the command line: the file opens with
    # the reader that checks it.
    KeyManager(str(tmp_path / "keys")).load_identity(agent.did, password)
    agent.add_post_quantum_key(SLH)
    assert AgentIdentity.from_store(agent.did, store)._keypair.slhdsa128_keypair() is not None


@pytest.mark.post_quantum_default
def test_a_new_identity_saved_at_birth_keeps_the_key(tmp_path):
    folder = str(tmp_path / "keys")
    agent = AgentIdentity("agent.example", store=EncryptedFileKeyStore(folder))
    with pytest.raises(ValueError, match="never replaced"):
        agent.add_post_quantum_key()
    public = agent.add_post_quantum_key(SLH)
    again = AgentIdentity.from_store(agent.did, EncryptedFileKeyStore(folder))
    assert again._keypair.key_for("SLH-DSA-SHA2-128s").public_key == public
    assert again._keypair.key_for("ML-DSA-44") == agent._keypair.key_for("ML-DSA-44")


@pytest.mark.post_quantum_default
def test_a_memory_store_keeps_the_key():
    store = MemoryKeyStore()
    agent = AgentIdentity("agent.example", store=store)
    public = agent.add_post_quantum_key(SLH)
    assert (
        AgentIdentity.from_store(agent.did, store)._keypair.key_for("SLH-DSA-SHA2-128s").public_key
        == public
    )


def test_an_identity_in_the_os_keyring_gets_its_key_saved_there(monkeypatch):
    keyring_core = pytest.importorskip("keyring.core")
    from keyring.backend import KeyringBackend

    from vouch.keys.store import KeyringKeyStore

    class InMemory(KeyringBackend):
        priority = 1
        entries: dict = {}

        def get_password(self, service, username):
            return InMemory.entries.get((service, username))

        def set_password(self, service, username, password):
            InMemory.entries[(service, username)] = password

        def delete_password(self, service, username):
            InMemory.entries.pop((service, username), None)

    monkeypatch.setattr(keyring_core, "_keyring_backend", InMemory())
    store = KeyringKeyStore()
    made = keys()
    store.save(made)
    agent = AgentIdentity.from_store(made.did, store)
    first = agent.add_post_quantum_key()
    second = agent.add_post_quantum_key(SLH)
    again = AgentIdentity.from_store(made.did, KeyringKeyStore())
    assert again._keypair.key_for("ML-DSA-44").public_key == first
    assert again._keypair.key_for("SLH-DSA-SHA2-128s").public_key == second
    signed = again.sign_post_quantum(intent("kr"))
    assert suites_of(signed) == [ED, ML, SLH]
    assert pinned(agent, signed)[0]
    # Another identity put in its place is left alone.
    store.save(keys())  # the same did:web, another key
    other = AgentIdentity.from_keypair(made)
    other._store = store
    with pytest.raises(IdentityError, match="not the one held here"):
        other.add_post_quantum_key()


def _file_bytes(tmp_path, did):
    return (tmp_path / "keys" / (did.replace(":", "-") + ".json")).read_bytes()


def test_a_file_that_now_holds_another_identity_is_left_alone(tmp_path):
    agent = _saved_file(tmp_path)
    impostor = keys()  # the same DID, another key
    EncryptedFileKeyStore(str(tmp_path / "keys")).save(impostor)
    before = _file_bytes(tmp_path, agent.did)
    with pytest.raises(IdentityError, match="not the one held here"):
        agent.add_post_quantum_key()
    assert _file_bytes(tmp_path, agent.did) == before
    assert agent._keypair.additional_keys == []


def test_a_file_that_gained_a_key_elsewhere_is_left_alone(tmp_path):
    agent = _saved_file(tmp_path)
    KeyManager(str(tmp_path / "keys")).ensure_post_quantum_key(agent.did)
    before = _file_bytes(tmp_path, agent.did)
    with pytest.raises(IdentityError, match="not the one held here"):
        agent.add_post_quantum_key()
    assert _file_bytes(tmp_path, agent.did) == before
    assert agent._keypair.additional_keys == []


def test_a_file_that_lost_a_key_is_left_alone(tmp_path):
    store = EncryptedFileKeyStore(str(tmp_path / "keys"))
    made = keys(ML)
    store.save(made)
    agent = AgentIdentity.from_store(made.did, store)
    store.save(KeyPair(made.private_key_jwk, made.public_key_jwk, made.did))
    before = _file_bytes(tmp_path, agent.did)
    with pytest.raises(IdentityError, match="not the one held here"):
        agent.add_post_quantum_key(SLH)
    assert _file_bytes(tmp_path, agent.did) == before
    assert len(agent._keypair.additional_keys) == 1


class FlakyStore(MemoryKeyStore):
    """A store that fails to save while ``broken`` is set."""

    broken = False

    def save(self, identity):
        if self.broken:
            raise OSError("disk full")
        return super().save(identity)


def test_a_store_that_fails_changes_nothing():
    store = FlakyStore()
    agent = AgentIdentity.from_keypair(keys())
    agent.save(store)
    store._items[agent.did] = copy.deepcopy(agent._keypair)  # a copy, as a real store keeps
    store.broken = True
    with pytest.raises(OSError):
        agent.add_post_quantum_key()
    assert agent._keypair.additional_keys == []
    assert store._items[agent.did].additional_keys == []
    store.broken = False
    public = agent.add_post_quantum_key()
    assert store.load(agent.did).key_for("ML-DSA-44").public_key == public


def test_a_store_that_lost_the_identity_or_names_another_changes_nothing():
    store = MemoryKeyStore()
    agent = AgentIdentity.from_keypair(keys())
    agent.save(store)
    store.delete(agent.did)
    with pytest.raises(FileNotFoundError):
        agent.add_post_quantum_key()
    other = keys(domain="other.example")
    store._items[agent.did] = other
    with pytest.raises(IdentityError):
        agent.add_post_quantum_key()
    assert agent._keypair.additional_keys == [] and other.additional_keys == []


def test_threads_that_add_at_once_get_one_key():
    agent = AgentIdentity.from_keypair(keys())
    added, refused = [], []
    ready = threading.Barrier(8)

    def add():
        ready.wait(30)
        try:
            added.append(agent.add_post_quantum_key())
        except ValueError:
            refused.append(1)

    threads = [threading.Thread(target=add) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(120)
    assert len(added) == 1 and len(refused) == 7
    assert [k.public_key for k in agent._keypair.additional_keys] == added


@pytest.mark.post_quantum_default
def test_a_new_identity_in_memory_and_its_signer_agree():
    """A new identity in memory holds its key from the start; an add is
    refused, and both ways to sign use that one key."""
    agent = AgentIdentity(persist=False)
    agent.signer.sign_post_quantum(intent("l1"))
    with pytest.raises(ValueError, match="never replaced"):
        agent.add_post_quantum_key()
    signed = agent.sign_post_quantum(intent("l2"))
    assert pinned(agent, signed)[0]


# ---------------------------------------------------------------------------
# from_backend
# ---------------------------------------------------------------------------


def _backend(seed=None):
    key = (
        Ed25519PrivateKey.generate() if seed is None else Ed25519PrivateKey.from_private_bytes(seed)
    )
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    calls = []

    def sign(data):
        calls.append(bytes(data))
        return key.sign(bytes(data))

    return raw, sign, calls


@pytest.mark.parametrize("form", ["raw", "multikey", "jwk"])
def test_a_key_held_elsewhere_signs_delegates_and_verifies(form):
    raw, sign, calls = _backend()
    mk = multikey.encode_ed25519_public(raw)
    public = {
        "raw": raw,
        "multikey": mk,
        "jwk": Signer.from_backend("did:web:agent.example", mk, sign).get_public_key_jwk(),
    }[form]
    agent = AgentIdentity.from_backend("did:web:agent.example", public, sign)
    signed = agent.sign(intent(f"b-{form}"))
    assert calls and all(len(c) == 64 for c in calls)
    assert agent.verify(signed)[0]
    assert vouch.verify(agent.sign(intent(f"b2-{form}")), public_key=mk)[0]
    grant = agent.delegate(
        action="read", target="files", resource="reports", to=generate_identity().did
    )
    assert grant["credentialSubject"]["intent"]["delegatee"]


def test_a_did_key_held_elsewhere():
    raw, sign, _ = _backend()
    did = "did:key:" + multikey.encode_ed25519_public(raw)
    agent = AgentIdentity.from_backend(did, raw, sign)
    assert vouch.verify(agent.sign(intent("dk")), trusted_root=[did])[0]
    with pytest.raises(ValueError):
        AgentIdentity.from_backend(
            "did:key:" + multikey.encode_ed25519_public(_backend()[0]), raw, sign
        )


def test_a_backend_that_signs_with_another_key_is_refused():
    raw, _, _ = _backend()
    _, other, _ = _backend()
    agent = AgentIdentity.from_backend("did:web:agent.example", raw, other)
    with pytest.raises(ValueError):
        agent.sign(INTENT)
    with pytest.raises(ValueError):
        agent.delegate(
            action="read", target="files", resource="reports", to=generate_identity().did
        )


@pytest.mark.parametrize("answer", [b"", None, b"\x00" * 63, b"\x00" * 64, "x" * 64, 7])
def test_a_backend_that_gives_back_nonsense_is_refused(answer):
    raw, _, _ = _backend()
    agent = AgentIdentity.from_backend("did:web:agent.example", raw, lambda data: answer)
    with pytest.raises(ValueError):
        agent.sign(INTENT)


def test_a_backend_that_fails_fails():
    raw, _, _ = _backend()

    def down(data):
        raise RuntimeError("the key service is down")

    agent = AgentIdentity.from_backend("did:web:agent.example", raw, down)
    with pytest.raises(RuntimeError):
        agent.sign(INTENT)


def test_a_key_held_elsewhere_cannot_sign_post_quantum_save_or_be_handed_out(tmp_path):
    raw, sign, calls = _backend()
    agent = AgentIdentity.from_backend("did:web:agent.example", raw, sign)
    files, memory = EncryptedFileKeyStore(str(tmp_path / "keys")), MemoryKeyStore()
    for ask in (
        lambda: agent.sign_post_quantum(INTENT),
        lambda: agent.sign_post_quantum(INTENT, suites=[ML]),
        agent.add_post_quantum_key,
        lambda: agent.add_post_quantum_key(SLH),
        lambda: agent.save(files),
        lambda: agent.save(memory),
        agent.save,
    ):
        with pytest.raises(ValueError, match="held elsewhere"):
            ask()
    for name in ("private_key_jwk", "keypair"):
        with pytest.raises(PermissionError, match="held elsewhere"):
            getattr(agent, name)
    assert calls == [] and files.list() == [] and memory.list() == []
    assert agent._keypair.additional_keys == []


@pytest.mark.parametrize(
    "public",
    [
        b"\x01" * 31,
        b"\x01" * 33,
        "z" + "1" * 10,
        "not a key",
        "{}",
        "[]",
        "null",
        '{"kty": "OKP", "crv": "X25519", "x": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"}',
        '{"kty": "OKP", "crv": "Ed25519", "x": "!!"}',
        '{"kty": "OKP", "crv": "Ed25519", "x": 5}',
        "[" * 100000,
        # A fixed name: the key is new on each run, and test workers must agree.
        pytest.param(new_post_quantum_key().public_key, id="ml-dsa-44 public key"),
        12,
        None,
    ]
    + sorted(small_order_encodings())[:3],
)
def test_a_public_key_that_is_not_an_ed25519_key_is_refused(public):
    _, sign, calls = _backend()
    with pytest.raises(ValueError) as refused:
        AgentIdentity.from_backend("did:web:agent.example", public, sign)
    assert calls == []
    if isinstance(public, str) and len(public) < 200:
        assert public not in str(refused.value)


def test_a_private_key_given_as_the_public_one_is_refused_and_not_shown():
    private = generate_identity().private_key_jwk
    _, sign, _ = _backend()
    with pytest.raises(ValueError, match="private key") as refused:
        AgentIdentity.from_backend("did:web:agent.example", private, sign)
    assert json.loads(private)["d"] not in str(refused.value)


def test_from_backend_needs_a_did_and_a_function():
    raw, sign, _ = _backend()
    for did, fn in (("", sign), ("did:web:agent.example", None), ("did:web:agent.example", "sign")):
        with pytest.raises(ValueError):
            AgentIdentity.from_backend(did, raw, fn)
