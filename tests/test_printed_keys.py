"""Printing a value that holds a private key shows no secret."""

import json

import pytest

from vouch import generate_identity
from vouch.keys.kms import KeyConfig


def _secrets(keys):
    private = json.loads(keys.private_key_jwk)["d"]
    found = [private, keys.private_key_jwk]
    found += [key.private_key.hex() for key in keys.additional_keys]
    found += [repr(key.private_key) for key in keys.additional_keys]
    return found


@pytest.mark.post_quantum_default
def test_printing_a_key_pair_shows_no_secret():
    keys = generate_identity(domain="agent.example.com")
    assert keys.additional_keys, "a new identity holds its post-quantum key"
    for text in (repr(keys), str(keys), f"{keys}", repr([keys])):
        for secret in _secrets(keys):
            assert secret not in text
        assert keys.did in text


def test_printing_a_key_config_shows_no_secret():
    keys = generate_identity()
    config = KeyConfig(private_key_jwk=keys.private_key_jwk, did=keys.did)
    for text in (repr(config), str(config)):
        assert json.loads(keys.private_key_jwk)["d"] not in text
        assert keys.did in text
