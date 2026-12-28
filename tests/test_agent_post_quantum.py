"""An AgentIdentity and its post-quantum keys: a new identity holds one from the start,
it signs with the keys its identity holds, checks its own post-quantum
credentials with them, and says how to get a key when it has none."""

import copy
import json
import re
import socket
import threading

import pytest

import vouch
from vouch import AgentIdentity, Signer, generate_identity, sign_intent
from vouch.crypto import multikey
from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair
from vouch.keys import KeyPair, new_post_quantum_key, new_slhdsa128_key
from vouch.keys.store import EncryptedFileKeyStore, MemoryKeyStore

pytest.importorskip("pqcrypto")

INTENT = {"action": "read", "target": "files", "resource": "r/1"}
ML = "mldsa44-jcs-2024"
SLH = "slhdsa128-jcs-2024"
HOW = r"Add one with agent\.add_post_quantum_key\(\)"
NONE = "holds no post-quantum key, so it cannot sign with one"
NEW = r"A new identity made with AgentIdentity\(\) holds one from the start"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    """No name is looked up: a DID document is never fetched here."""

    def nowhere(*args, **kwargs):
        raise socket.gaierror("offline")

    monkeypatch.setattr(socket, "getaddrinfo", nowhere)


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


# ---------------------------------------------------------------------------
# verify: its own post-quantum credentials
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("held", [(ML,), (ML, SLH), (SLH,)])
def test_it_checks_its_own_post_quantum_credential(held):
    agent = AgentIdentity.from_keypair(keys(*held))
    signed = agent.signer.sign_post_quantum(INTENT, post_quantum_suites=list(held))
    assert suites_of(signed) == ["eddsa-jcs-2022", *held]
    ok, passport = agent.verify(signed)
    assert ok and passport.issuer == agent.did
    # As text too. Each post-quantum key it holds needs its proof, so a
    # credential with one post-quantum proof of the two is refused.
    one = json.dumps(agent.signer.sign_post_quantum(INTENT, post_quantum_suites=[held[0]]))
    assert agent.verify(one)[0] is (len(held) == 1)


@pytest.mark.parametrize("held", [(), (ML,), (ML, SLH)])
def test_its_plain_credentials_verify_on_the_opt_out_only_with_no_key_of_its_own(held):
    """Its own ML-DSA key always needs its proof, even on the opt-out."""
    agent = AgentIdentity.from_keypair(keys(*held))
    plain = agent.sign(INTENT, post_quantum=False)
    assert agent.verify(plain, require_post_quantum=False)[0] is (held == ())
    assert agent.verify(plain, require_post_quantum=True)[0] is False


@pytest.mark.parametrize("password", [None, "correct horse"])
def test_a_saved_identity_checks_what_an_earlier_run_signed(tmp_path, password):
    store = EncryptedFileKeyStore(str(tmp_path / "keys"), password)
    made = keys(ML, SLH)
    store.save(made)
    signed = AgentIdentity.from_store(made.did, store).signer.sign_post_quantum(INTENT)
    ok, passport = AgentIdentity.from_store(made.did, store).verify(signed)
    assert ok and passport.action == "read"


def test_a_changed_post_quantum_credential_is_not_valid():
    agent = AgentIdentity.from_keypair(keys(ML, SLH))
    signed = agent.signer.sign_post_quantum(INTENT)

    changed = copy.deepcopy(signed)
    changed["credentialSubject"]["intent"]["resource"] = "r/2"
    assert not agent.verify(changed)[0]

    for index in range(3):
        broken = copy.deepcopy(signed)
        value = broken["proof"][index]["proofValue"]
        broken["proof"][index]["proofValue"] = value[:-3] + (
            "AAA" if value[-3:] != "AAA" else "BBB"
        )
        assert not agent.verify(broken)[0], index

    # proofs of another credential of its own
    other = agent.signer.sign_post_quantum(dict(INTENT, resource="r/3"))
    assert not agent.verify(dict(signed, proof=other["proof"]))[0]
    # accepted once, and only once
    assert agent.verify(signed)[0]
    assert "already used" in agent.verify(signed).reason


def test_a_post_quantum_proof_made_with_another_key_is_not_valid():
    """The same DID and Ed25519 key, another ML-DSA-44 key."""
    mine = keys(ML)
    agent = AgentIdentity.from_keypair(mine)
    signer = Signer(mine.private_key_jwk, mine.did, mldsa_keypair=generate_mldsa_keypair())
    outcome = agent.verify(signer.sign_post_quantum(INTENT))
    assert tuple(outcome) == (False, None) and outcome.reason


def test_a_post_quantum_proof_it_has_no_key_for_is_not_valid():
    """Anyone can send one: the answer is no, with the reason, and no error."""
    mine = keys()
    agent = AgentIdentity.from_keypair(mine)
    for suites in ([ML], [SLH], [ML, SLH]):
        signer = Signer(
            mine.private_key_jwk,
            mine.did,
            mldsa_keypair=generate_mldsa_keypair(),
            slhdsa128_keypair=KeyPair("", "", None, [new_slhdsa128_key()]).slhdsa128_keypair(),
        )
        outcome = agent.verify(signer.sign_post_quantum(INTENT, post_quantum_suites=suites))
        assert tuple(outcome) == (False, None)
        assert outcome.reason.endswith("key to check the post-quantum proof with")


@pytest.mark.parametrize(
    "proof",
    [
        None,
        [],
        "x",
        5,
        [None],
        [5, "x", []],
        [{"cryptosuite": ML}],
        [{"cryptosuite": [ML]}],
        [{"cryptosuite": {}}],
        {"cryptosuite": ML},
        [{"cryptosuite": ML}] * 3,
    ],
)
def test_a_malformed_proof_is_not_valid(proof):
    agent = AgentIdentity.from_keypair(keys(ML, SLH))
    signed = dict(agent.sign(INTENT), proof=proof)
    assert tuple(agent.verify(signed)) == (False, None)
    assert tuple(agent.verify(json.dumps(signed))) == (False, None)


def test_another_agents_credential_is_not_checked_with_its_own_keys():
    one, two = (
        AgentIdentity.from_keypair(keys(ML)),
        AgentIdentity.from_keypair(keys(ML, domain="two.example")),
    )
    signed = two.signer.sign_post_quantum(INTENT)
    assert not one.verify(dict(signed, issuer=one.did))[0]
    assert not one.verify(signed, allow_did_resolution=False)[0]


# ---------------------------------------------------------------------------
# signing: only with a key the identity holds
# ---------------------------------------------------------------------------


def _loaded():
    made = keys()
    return AgentIdentity.load(made.private_key_jwk, made.did)


def _did_key():
    made = generate_identity()
    return AgentIdentity.load(made.private_key_jwk, made.did)


def _from_store(tmp_path):
    store = EncryptedFileKeyStore(str(tmp_path / "keys"))
    made = keys()
    store.save(made)
    return AgentIdentity.from_store(made.did, store)


IDENTITIES = {
    "load": lambda tmp_path: _loaded(),
    "load a did:key": lambda tmp_path: _did_key(),
    "from_keypair": lambda tmp_path: AgentIdentity.from_keypair(keys()),
    "from_store": _from_store,
}


@pytest.mark.parametrize("which", sorted(IDENTITIES))
def test_without_a_key_it_says_how_to_get_one(tmp_path, which):
    agent = IDENTITIES[which](tmp_path)
    signer = agent.signer
    for ask in (
        lambda: signer.sign_post_quantum(INTENT),
        lambda: signer.sign_post_quantum(INTENT, post_quantum_suites=[ML]),
        lambda: signer.attach_proof_set(agent.sign(INTENT)),
        signer.public_key_mldsa,
        signer.public_key_mldsa_multikey,
        lambda: sign_intent(
            "read", target="files", resource="r/1", signer=signer, post_quantum=True
        ),
    ):
        with pytest.raises(vouch.keys.IdentityError, match=NONE) as refused:
            ask()
        said = str(refused.value)
        assert agent.did in said and re.search(NEW, said) and re.search(HOW, said)
        # An identity saved nowhere is told to save it, so the next run has
        # the same key.
        assert ("then save the identity with agent.save()" in said) == (which != "from_store")
    assert not signer.has_saved_mldsa_key()
    # Plain signing goes on as before.
    assert agent.verify(agent.sign(INTENT))[0]


def test_the_call_it_names_adds_the_key(tmp_path):
    """What the message says to do gives the saved identity a key it then
    signs with, the next run too."""
    folder = str(tmp_path / "keys")
    agent = _from_store(tmp_path)
    with pytest.raises(ValueError, match=HOW):
        agent.signer.sign_post_quantum(INTENT)
    with pytest.raises(ValueError, match=HOW):
        agent.sign_post_quantum(INTENT)
    agent.add_post_quantum_key()
    assert agent.verify(agent.signer.sign_post_quantum(INTENT))[0]
    again = AgentIdentity.from_store(agent.did, EncryptedFileKeyStore(folder))
    assert again.verify(again.signer.sign_post_quantum(INTENT))[0]
    assert again.signer.public_key_mldsa() == agent.signer.public_key_mldsa()


def test_a_loaded_identity_keeps_its_did_the_way_the_message_says(tmp_path):
    """AgentIdentity.load holds no post-quantum key. Adding one and saving the
    identity, as the message says, gives the same DID a key it signs with."""
    folder = str(tmp_path / "keys")
    agent = _loaded()
    with pytest.raises(ValueError, match="agent.save()"):
        agent.signer.sign_post_quantum(INTENT)
    agent.add_post_quantum_key()
    agent.save(EncryptedFileKeyStore(folder))
    again = AgentIdentity.from_store(agent.did, EncryptedFileKeyStore(folder))
    assert again.did == agent.did
    assert again.verify(again.signer.sign_post_quantum(INTENT))[0]
    assert again.signer.public_key_mldsa() == agent.signer.public_key_mldsa()


def test_both_ways_to_sign_post_quantum_give_the_same_answer():
    """signer.sign_post_quantum and sign_post_quantum refuse with the same words,
    and neither makes a key up that the other then uses."""
    agent = _loaded()
    said = []
    for ask in (
        lambda: agent.signer.sign_post_quantum(INTENT),
        lambda: agent.sign_post_quantum(INTENT),
    ):
        with pytest.raises(vouch.keys.IdentityError) as refused:
            ask()
        said.append(str(refused.value))
    assert said[0] == said[1]
    assert agent.keypair.additional_keys == []


def test_an_identity_with_an_slh_dsa_key_alone_signs_with_it():
    agent = AgentIdentity.from_keypair(keys(SLH))
    signed = agent.signer.sign_post_quantum(INTENT, post_quantum_suites=[SLH])
    assert agent.verify(signed)[0]
    with pytest.raises(ValueError, match=NONE):
        agent.signer.sign_post_quantum(INTENT)


@pytest.mark.post_quantum_default
def test_a_new_identity_in_memory_keeps_one_key_for_as_long_as_it_lives():
    """Nothing of it is saved: its keys live and end with the program."""
    agent = AgentIdentity(persist=False, allow_key_export=True)
    first = agent.signer.public_key_mldsa_multikey()
    one, two = agent.signer.sign_post_quantum(INTENT), agent.signer.sign_post_quantum(INTENT)
    assert agent.verify(one)[0] and agent.verify(two)[0]
    assert agent.signer.public_key_mldsa_multikey() == first
    assert [k.public_key for k in agent.keypair.additional_keys] == [first]
    # Whoever is given the key can check it.
    assert vouch.verify(
        agent.signer.sign_post_quantum(INTENT),
        public_key=agent.public_key_jwk,
        mldsa_public_key=multikey.decode(first)[1],
    )[0]


@pytest.mark.post_quantum_default
@pytest.mark.parametrize("password", [None, "correct horse"])
def test_a_new_identity_is_saved_with_its_key(tmp_path, password):
    store = EncryptedFileKeyStore(str(tmp_path / "keys"), password)
    agent = AgentIdentity("agent.example", store=store)
    assert agent.signer.has_saved_mldsa_key()
    signed = agent.signer.sign_post_quantum(INTENT)
    again = AgentIdentity.from_store(agent.did, store)
    assert again.verify(signed)[0]
    assert again.signer.public_key_mldsa() == agent.signer.public_key_mldsa()
    assert again.verify(again.signer.sign_post_quantum(INTENT))[0]


@pytest.mark.post_quantum_default
def test_a_new_identity_in_the_os_keyring_signs_post_quantum(monkeypatch):
    """A keyring has no command that adds a key, so the key is there from the start."""
    keyring = pytest.importorskip("keyring")
    from keyring.backend import KeyringBackend

    from vouch.keys.store import KeyringKeyStore

    class InMemory(KeyringBackend):
        priority = 1

        def __init__(self):
            super().__init__()
            self.held = {}

        def get_password(self, service, name):
            return self.held.get((service, name))

        def set_password(self, service, name, value):
            self.held[(service, name)] = value

        def delete_password(self, service, name):
            self.held.pop((service, name), None)

    before = keyring.get_keyring()
    keyring.set_keyring(InMemory())
    try:
        store = KeyringKeyStore()
        agent = AgentIdentity("agent.example", store=store)
        signed = agent.signer.sign_post_quantum(INTENT)
        assert agent.verify(agent.signer.sign_post_quantum(INTENT))[0]
        again = AgentIdentity.from_store(agent.did, store)
        assert again.verify(signed)[0]
        assert again.verify(again.signer.sign_post_quantum(INTENT))[0]
    finally:
        keyring.set_keyring(before)


class _Windows:
    """A keyring that, like the Windows Credential Manager, holds at most 2560
    bytes in one entry, written as UTF-16."""

    def __init__(self):
        from keyring.backend import KeyringBackend

        class WinVaultKeyring(KeyringBackend):
            priority = 1

            def __init__(self):
                super().__init__()
                self.held = {}

            def get_password(self, service, name):
                return self.held.get((service, name))

            def set_password(self, service, name, value):
                if len(value.encode("utf-16-le")) > 2560:
                    raise OSError(1783, "CredWrite", "The stub received bad data.")
                self.held[(service, name)] = value

            def delete_password(self, service, name):
                self.held.pop((service, name), None)

        self.backend = WinVaultKeyring()


@pytest.fixture
def windows_keyring(monkeypatch):
    keyring = pytest.importorskip("keyring")
    import vouch.keys.store as store_module

    for name in ("VOUCH_KEY", "VOUCH_KEY_PASSPHRASE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(store_module, "_ON_WINDOWS", True)
    fake = _Windows().backend
    before = keyring.get_keyring()
    keyring.set_keyring(fake)
    try:
        yield fake
    finally:
        keyring.set_keyring(before)


def test_the_keyring_says_plainly_when_an_entry_is_too_large(windows_keyring):
    from vouch.keys.store import KeyringEntryTooLargeError, KeyringKeyStore

    made = generate_identity(post_quantum=True)
    with pytest.raises(KeyringEntryTooLargeError, match="at most 2560 bytes"):
        KeyringKeyStore().save(made)
    assert windows_keyring.held == {}
    # Ed25519 alone fits.
    plain = generate_identity()
    KeyringKeyStore().save(plain)
    assert KeyringKeyStore().load(plain.did).did == plain.did


def test_converting_keys_into_a_keyring_without_room_says_so_plainly(
    windows_keyring, tmp_path, monkeypatch, capsys
):
    from vouch import cli
    from vouch.keys import KeyManager

    folder = tmp_path / "keys"
    folder.mkdir()
    real = KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=str(folder): real(self, str(folder))
    )
    made = generate_identity("agent.example.com", post_quantum=True)
    KeyManager().save_identity(made)
    convert = ["keys", "convert", "--from-keystore", made.did, "--to-keyring"]
    assert cli.main(convert) == 1
    said = capsys.readouterr().err
    assert "at most 2560 bytes" in said and "--out <file>" in said
    assert windows_keyring.held == {}


@pytest.mark.post_quantum_default
def test_a_new_identity_is_kept_when_the_keyring_has_no_room_for_its_key(windows_keyring, caplog):
    """It is saved with its Ed25519 key alone, so the next run finds it. It
    then says plainly that it cannot sign post-quantum."""
    from vouch.keys.store import KeyringKeyStore

    with caplog.at_level("WARNING"):
        agent = AgentIdentity()
    assert isinstance(agent._store, KeyringKeyStore)
    assert "Ed25519 key alone" in caplog.text and "in memory only" not in caplog.text
    again = AgentIdentity.from_store(agent.did, KeyringKeyStore())
    plain = agent.sign(INTENT, post_quantum=False)
    assert not again.verify(plain)[0]
    assert again.verify(plain, require_post_quantum=False)[0]
    assert not agent.signer.has_saved_mldsa_key()
    with pytest.raises(vouch.keys.IdentityError, match="VOUCH_KEY_PASSPHRASE is set"):
        agent.sign(INTENT)
    with pytest.raises(vouch.keys.IdentityError, match="VOUCH_KEY_PASSPHRASE is set"):
        agent.signer.sign_post_quantum(INTENT)


@pytest.mark.post_quantum_default
def test_the_keyring_refusal_names_a_way_that_works(windows_keyring, tmp_path, monkeypatch):
    """Following the words of the refusal gives an identity that signs
    post-quantum, the next run too."""
    from vouch.keys import KeyManager
    from vouch.keys.store import EncryptedFileKeyStore as Files

    folder = str(tmp_path / "keys")
    real = KeyManager.__init__
    monkeypatch.setattr(KeyManager, "__init__", lambda self, key_dir=folder: real(self, folder))
    agent = AgentIdentity()
    with pytest.raises(vouch.keys.IdentityError) as refused:
        agent.sign_post_quantum(INTENT)
    said = str(refused.value)
    assert "add_post_quantum_key(): it is saved" not in said
    assert "agent.save(password=...)" in said and "AgentIdentity.from_store" in said
    agent.save(password="correct horse")
    agent.add_post_quantum_key()
    signed = agent.sign_post_quantum(INTENT)
    again = AgentIdentity.from_store(agent.did, Files(password="correct horse"))
    assert again.verify(signed).valid
    assert again.verify(again.sign_post_quantum(dict(INTENT, resource="r/2"))).valid


@pytest.mark.post_quantum_default
def test_with_a_passphrase_the_key_file_keeps_the_post_quantum_key(
    windows_keyring, tmp_path, monkeypatch
):
    from vouch.keys import KeyManager
    from vouch.keys.store import EncryptedFileKeyStore as Files

    folder = str(tmp_path / "keys")
    real = KeyManager.__init__
    monkeypatch.setattr(KeyManager, "__init__", lambda self, key_dir=folder: real(self, folder))
    agent = AgentIdentity(password="correct horse")
    assert isinstance(agent._store, Files)
    signed = agent.signer.sign_post_quantum(INTENT)
    assert AgentIdentity.from_store(agent.did, Files(folder, "correct horse")).verify(signed)[0]


@pytest.mark.post_quantum_default
@pytest.mark.parametrize("password", [None, "correct horse"])
def test_saving_it_later_saves_the_key_it_signed_with(tmp_path, password):
    store = EncryptedFileKeyStore(str(tmp_path / "keys"), password)
    agent = AgentIdentity("agent.example", persist=False)
    signed = agent.signer.sign_post_quantum(INTENT)
    agent.save(store)
    again = AgentIdentity.from_store(agent.did, store)
    assert again.verify(signed)[0]
    assert again.signer.public_key_mldsa() == agent.signer.public_key_mldsa()
    assert agent.verify(agent.signer.sign_post_quantum(INTENT))[0]


@pytest.mark.post_quantum_default
def test_a_memory_store_keeps_the_key_too():
    store = MemoryKeyStore()
    agent = AgentIdentity("agent.example", store=store)
    signed = agent.signer.sign_post_quantum(INTENT)
    assert AgentIdentity.from_store(agent.did, store).verify(signed)[0]


@pytest.mark.post_quantum_default
def test_without_the_post_quantum_library_a_new_identity_is_ed25519_alone(monkeypatch):
    import vouch.agent as agent_module

    real = agent_module.generate_identity

    def without(domain=None, post_quantum=True, post_quantum_suite=ML):
        if post_quantum:
            raise ImportError("no pqcrypto")
        return real(domain, post_quantum=False)

    monkeypatch.setattr(agent_module, "generate_identity", without)
    agent = AgentIdentity("agent.example", persist=False)
    # It signs with Ed25519 alone only when asked, and its credentials pass
    # only a verifier that opts out.
    for ask in (lambda: agent.sign(INTENT), lambda: agent.signer.sign_post_quantum(INTENT)):
        with pytest.raises(vouch.keys.IdentityError, match=NONE):
            ask()
    plain = agent.sign(INTENT, post_quantum=False)
    assert not agent.verify(plain)[0]
    assert agent.verify(plain, require_post_quantum=False)[0]


@pytest.mark.post_quantum_default
def test_the_signer_holds_the_key_of_its_identity_as_signer_from_keypair_does():
    """It holds the identity's key from the start, the same key every time,
    and a signer built from the same keys holds the same one."""
    agent = AgentIdentity(persist=False, allow_key_export=True)
    held = agent._keypair.mldsa_keypair()
    assert held is not None
    plain = Signer.from_keypair(agent._keypair)
    assert agent.signer._mldsa_public == plain._mldsa_public == held[0]
    agent.signer.sign_post_quantum(INTENT)
    assert agent.signer._mldsa_public == held[0]
    assert agent.signer.has_saved_mldsa_key()


@pytest.mark.post_quantum_default
def test_threads_that_sign_first_at_once_agree_on_the_key():
    agent = AgentIdentity(persist=False, allow_key_export=True)
    signed, errors = [], []
    ready = threading.Barrier(8)

    def sign():
        try:
            ready.wait(10)
            signed.append(agent.signer.sign_post_quantum(INTENT))
        except Exception as e:  # pragma: no cover - reported below
            errors.append(e)

    threads = [threading.Thread(target=sign) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert errors == [] and len(signed) == 8
    assert len(agent.keypair.additional_keys) == 1
    assert all(agent.verify(one)[0] for one in signed)


# ---------------------------------------------------------------------------
# verify: bytes, and a key given by the caller
# ---------------------------------------------------------------------------


@pytest.mark.post_quantum_default
def test_its_own_post_quantum_credential_as_bytes_is_checked_with_its_keys():
    agent = AgentIdentity(persist=False)
    signed = json.dumps(agent.signer.sign_post_quantum(INTENT))
    assert agent.verify(signed.encode())[0]
    assert agent.verify(bytearray(json.dumps(agent.signer.sign_post_quantum(INTENT)).encode()))[0]
    assert tuple(agent.verify(b"\xff\xfe{")) == (False, None)


@pytest.mark.post_quantum_default
@pytest.mark.parametrize("whose", ["its own", "another agent's"])
def test_a_post_quantum_credential_with_a_key_given_is_not_valid_without_raising(whose):
    """Anyone can send one: the answer is no, with the reason, and no error."""
    one, two = AgentIdentity(persist=False), AgentIdentity(persist=False)
    issuer = one if whose == "its own" else two
    signed = issuer.signer.sign_post_quantum(INTENT)
    outcome = one.verify(signed, public_key=issuer.public_key_jwk)
    assert tuple(outcome) == (False, None)
    assert outcome.reason.endswith("key to check the post-quantum proof with")


# ---------------------------------------------------------------------------
# A signer on its own, and a key given by the caller
# ---------------------------------------------------------------------------


def test_a_signer_on_its_own_never_makes_a_key_up():
    """A Signer with no ML-DSA key refuses to sign post-quantum and says how
    to fix it: no verifier could know a key made up on the spot. Handed the
    key, it signs, and whoever is given the key can check it."""
    made = keys()
    for signer in (
        Signer(private_key=made.private_key_jwk, did=made.did),
        Signer.from_keypair(made),
    ):
        with pytest.raises(ValueError) as refused:
            signer.sign_post_quantum(INTENT)
        said = str(refused.value)
        assert NONE in said and "post_quantum=False" in said
        assert not signer.has_saved_mldsa_key()
    assert made.additional_keys == []
    pair = generate_mldsa_keypair()
    signer = Signer(private_key=made.private_key_jwk, did=made.did, mldsa_keypair=pair)
    signed = signer.sign_post_quantum(INTENT)
    ok, _ = vouch.verify(signed, public_key=made.public_key_jwk, mldsa_public_key=pair[0])
    assert ok


def test_an_explicit_public_key_still_decides():
    agent, other = AgentIdentity.from_keypair(keys(ML)), generate_identity("other.example")
    assert not agent.verify(agent.sign(INTENT), public_key=other.public_key_jwk)[0]
