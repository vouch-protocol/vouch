"""``Signer(private_key=...)`` takes the text of a key file."""

import json

import pytest

from vouch import Signer, generate_identity
from vouch.keys import KeyManager, keyfile, new_post_quantum_key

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
    assert signer.has_saved_mldsa44_key()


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
    with pytest.raises(ValueError, match="load_identity_file"):
        Signer(private_key=text, did=keys.did)
