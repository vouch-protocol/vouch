"""A verification method whose `type` is not a string names no key type."""

import pytest

from vouch.did import web as did_web

MK = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
DID = "did:web:example.com"


def _doc(vm_type):
    return did_web.DIDDocument.from_json(
        {
            "id": DID,
            "verificationMethod": [
                {
                    "id": DID + "#key-1",
                    "type": vm_type,
                    "controller": DID,
                    "publicKeyMultibase": MK,
                }
            ],
            "assertionMethod": [DID + "#key-1"],
        }
    )


@pytest.mark.parametrize("vm_type", [["Multikey"], 5, {"a": 1}, None, True])
def test_a_type_that_is_not_a_string_is_refused_cleanly(vm_type):
    with pytest.raises(ValueError):
        _doc(vm_type).assertion_key(DID, DID + "#key-1", "Ed25519")


def test_a_multikey_type_still_gives_the_key():
    assert len(_doc("Multikey").assertion_key(DID, DID + "#key-1", "Ed25519")) == 32
