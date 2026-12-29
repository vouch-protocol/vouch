"""``Signer(private_key=...)`` takes the text of a key file."""

import json
import os

import pytest
from jwcrypto import jwk

import vouch
from vouch import Signer, generate_identity
from vouch.signer import LOCKED_KEY_FILE
from vouch.keys import (
    KeyManager,
    keyfile,
    load_identity_file,
    make_identity,
    new_post_quantum_key,
    quiet_plaintext_log,
)

INTENT = {"action": "read_file", "target": "files", "resource": "reports/q3.txt"}


def _key_file(tmp_path, keys):
    path = tmp_path / f"{len(list(tmp_path.iterdir()))}.key.json"
    keyfile.save(str(path), keyfile.from_key_pair(keys, did=keys.did))
    return path.read_text()


def test_key_file_text_signs_as_the_did_it_names(tmp_path):
    keys = generate_identity("agent.example")
    text = _key_file(tmp_path, keys)
    for signer in (Signer(private_key=text), Signer(private_key=text, did=keys.did)):
        assert signer.sign(intent=INTENT)["issuer"] == keys.did


def test_key_file_brings_its_post_quantum_key(tmp_path):
    keys = generate_identity("agent.example")
    keys.additional_keys.append(new_post_quantum_key())
    signer = Signer(private_key=_key_file(tmp_path, keys))
    assert signer.has_saved_mldsa_key()


def test_private_multikey_needs_a_did(tmp_path):
    keys = generate_identity("agent.example")
    data = json.loads(_key_file(tmp_path, keys))
    secret = data["verificationMethod"][0]["secretKeyMultibase"]
    assert Signer(private_key=secret, did=keys.did).did == keys.did
    with pytest.raises(ValueError, match="requires 'did'"):
        Signer(private_key=secret)


def test_key_file_for_another_did_is_refused(tmp_path):
    text = _key_file(tmp_path, generate_identity("agent.example"))
    with pytest.raises(ValueError, match="the key file is for did:web:agent.example"):
        Signer(private_key=text, did="did:web:other.example")


@pytest.mark.parametrize("damage", ["truncated", "public key", "extra member"])
def test_damaged_key_file_is_refused_without_its_secret(tmp_path, damage):
    keys = generate_identity("agent.example")
    text = _key_file(tmp_path, keys)
    data = json.loads(text)
    secret = data["verificationMethod"][0]["secretKeyMultibase"]
    if damage == "truncated":
        text = text[: len(text) // 2]
    elif damage == "public key":
        other = json.loads(_key_file(tmp_path, generate_identity("agent.example")))
        data["verificationMethod"][0]["publicKeyMultibase"] = other["verificationMethod"][0][
            "publicKeyMultibase"
        ]
        text = json.dumps(data)
    else:
        data["extra"] = 1
        text = json.dumps(data)
    with pytest.raises(ValueError, match="private_key") as refused:
        Signer(private_key=text, did=keys.did)
    assert secret not in str(refused.value)


def test_plain_jwk_is_unchanged():
    keys = generate_identity("agent.example")
    assert Signer(private_key=keys.private_key_jwk, did=keys.did).did == keys.did
    with pytest.raises(ValueError, match="requires 'did'"):
        Signer(private_key=keys.private_key_jwk)
    with pytest.raises(ValueError, match="Invalid JWK private key"):
        Signer(private_key=keys.private_key_jwk[:-5], did=keys.did)


def test_locked_identity_file_points_to_the_passphrase(tmp_path):
    keys = generate_identity("agent.example")
    store = KeyManager(str(tmp_path))
    store.save_identity(keys, "a passphrase")
    with open(store._get_filename(keys.did)) as handle:
        text = handle.read()
    with pytest.raises(ValueError, match="load_identity_file") as refused:
        Signer(private_key=text, did=keys.did)
    assert refused.value.args[0] == LOCKED_KEY_FILE


def _data(tmp_path, keys):
    return json.loads(_key_file(tmp_path, keys))


@pytest.mark.post_quantum_default
def test_the_file_vouch_init_writes_signs_both_proofs_as_one_identity(tmp_path):
    made = make_identity(km=KeyManager(str(tmp_path / "keys")), plain=True)
    with open(made.key_file) as handle:
        signer = Signer(private_key=handle.read())
    keys = made.keys
    public, _secret = keys.mldsa_keypair()
    signed = signer.sign_post_quantum(INTENT)
    assert signed["issuer"] == keys.did
    assert {p["verificationMethod"].split("#")[0] for p in signed["proof"]} == {keys.did}
    assert vouch.verify(signed, public_key=keys.public_key_jwk, mldsa_public_key=public)[0]
    stranger = generate_identity("agent.example", post_quantum=True)
    assert not vouch.verify(
        signed, public_key=keys.public_key_jwk, mldsa_public_key=stranger.mldsa_keypair()[0]
    )[0]


def test_a_did_key_file_for_another_key_is_refused(tmp_path):
    mine, other = generate_identity(), generate_identity()
    forged = keyfile.KeyFile(did=other.did, ed25519_seed=keyfile.from_key_pair(mine).ed25519_seed)
    path = tmp_path / "forged.key.json"
    keyfile.save(str(path), forged)
    with pytest.raises(ValueError, match="did:key of a different key"):
        Signer(private_key=path.read_text())


@pytest.mark.parametrize("member", ["id", "controller"])
def test_a_did_web_file_whose_key_names_another_did_is_refused(tmp_path, member):
    keys = generate_identity("agent.example")
    data = _data(tmp_path, keys)
    method = data["verificationMethod"][0]
    method[member] = method[member].replace("agent.example", "other.example")
    with pytest.raises(ValueError, match="private_key"):
        Signer(private_key=json.dumps(data))


def test_a_post_quantum_key_from_another_identity_is_refused(tmp_path):
    keys = generate_identity("agent.example", post_quantum=True)
    other = generate_identity("agent.example", post_quantum=True)
    data, theirs = _data(tmp_path, keys), _data(tmp_path, other)
    secret = data["verificationMethod"][1]["secretKeyMultibase"]
    data["verificationMethod"][1]["publicKeyMultibase"] = theirs["verificationMethod"][1][
        "publicKeyMultibase"
    ]
    with pytest.raises(ValueError, match="private_key") as refused:
        Signer(private_key=json.dumps(data))
    assert secret not in str(refused.value)


def test_a_second_post_quantum_key_cannot_replace_the_files(tmp_path):
    keys = generate_identity("agent.example", post_quantum=True)
    text = _key_file(tmp_path, keys)
    other = generate_identity("agent.example", post_quantum=True).mldsa_keypair()
    with pytest.raises(ValueError, match="mldsa_keypair is not the key file's own key"):
        Signer(private_key=text, mldsa_keypair=other)
    assert Signer(private_key=text, mldsa_keypair=keys.mldsa_keypair()).did == keys.did


def test_an_unlocked_identity_file_says_to_convert_it(tmp_path):
    keys = generate_identity("agent.example")
    store = KeyManager(str(tmp_path))
    with quiet_plaintext_log():
        store.save_identity(keys, plain=True)
    with open(store._get_filename(keys.did)) as handle:
        text = handle.read()
    with pytest.raises(ValueError, match="vouch keys convert") as refused:
        Signer(private_key=text)
    assert json.loads(keys.private_key_jwk)["d"] not in str(refused.value)


def test_a_broken_private_multikey_is_refused_without_its_text():
    text = "z3u2" + "x" * 40
    with pytest.raises(ValueError, match="private_key: the text is not a private") as refused:
        Signer(private_key=text, did="did:web:agent.example")
    assert text not in str(refused.value)


def test_a_jwk_without_kty_gets_the_jwk_error_as_before():
    keys = generate_identity("agent.example")
    data = json.loads(keys.private_key_jwk)
    del data["kty"]
    with pytest.raises(ValueError, match="Invalid JWK private key"):
        Signer(private_key=json.dumps(data), did=keys.did)


def test_plain_jwk_signs_exactly_as_before():
    keys = generate_identity("agent.example")
    signer = Signer(private_key=keys.private_key_jwk, did=keys.did)
    assert signer._key.export() == jwk.JWK.from_json(keys.private_key_jwk).export()
    assert vouch.verify(signer.sign(INTENT), public_key=keys.public_key_jwk)[0]


def test_a_vault_locked_identity_file_says_to_open_it_from_its_path(tmp_path):
    from vouch.signer import VAULT_KEY_FILE

    keys = generate_identity("agent.example")
    store = KeyManager(str(tmp_path))
    store.save_identity(keys)
    path = store._get_filename(keys.did)
    with open(path) as handle:
        text = handle.read()
    with pytest.raises(ValueError) as refused:
        Signer(private_key=text, did=keys.did)
    assert refused.value.args[0] == VAULT_KEY_FILE
    assert Signer.from_keypair(load_identity_file(path)).did == keys.did


def _saved(tmp_path, keys, name="agent.key.json"):
    path = tmp_path / name
    keyfile.save(str(path), keyfile.from_key_pair(keys, did=keys.did))
    return path


def test_a_key_file_path_signs_as_the_did_it_names(tmp_path):
    keys = generate_identity("agent.example", post_quantum=True)
    signer = Signer(private_key=_saved(tmp_path, keys))
    assert signer.did == keys.did
    assert signer.has_saved_mldsa_key()
    assert signer.sign(intent=INTENT)["issuer"] == keys.did


def test_a_key_file_path_expands_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    keys = generate_identity("agent.example")
    _saved(tmp_path, keys)
    from pathlib import Path

    assert Signer(private_key=Path("~/agent.key.json")).did == keys.did


@pytest.mark.skipif(os.name != "posix", reason="file modes are POSIX only")
@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o620, 0o602])
def test_a_key_file_path_others_can_reach_is_refused(tmp_path, mode):
    keys = generate_identity("agent.example")
    path = _saved(tmp_path, keys)
    os.chmod(path, mode)
    secret = json.loads(path.read_text())["verificationMethod"][0]["secretKeyMultibase"]
    with pytest.raises(ValueError, match="chmod 600") as refused:
        Signer(private_key=path)
    assert str(path) in str(refused.value)
    assert secret not in str(refused.value)
    os.chmod(path, 0o600)
    assert Signer(private_key=path).did == keys.did


def test_a_missing_key_file_path_says_so(tmp_path):
    with pytest.raises(FileNotFoundError):
        Signer(private_key=tmp_path / "nothing.key.json")


def test_an_oversized_key_file_path_is_refused(tmp_path):
    path = tmp_path / "big.key.json"
    path.write_bytes(b" " * (1024 * 1024 + 1))
    os.chmod(path, 0o600)
    with pytest.raises(ValueError, match="too large"):
        Signer(private_key=path)


def test_a_locked_identity_path_is_refused_and_opens_as_the_message_says(tmp_path):
    from pathlib import Path

    keys = generate_identity("agent.example")
    store = KeyManager(str(tmp_path))
    store.save_identity(keys, "a passphrase")
    path = Path(store._get_filename(keys.did))
    with pytest.raises(ValueError) as refused:
        Signer(private_key=path)
    assert refused.value.args[0] == LOCKED_KEY_FILE
    from vouch.keys import load_identity_file

    opened = Signer.from_keypair(load_identity_file(str(path), "a passphrase"))
    assert opened.did == keys.did
