"""A pacing log's tree heads carry two signatures, and the verifier needs both."""

import copy

import pytest

from vouch import Signer, generate_identity
from vouch.accountability.transparency import TransparencyLog, sign_tree_head
from vouch.profiles.pacing import TrustedLog

pytestmark = pytest.mark.post_quantum_default

LOG_ID = "https://log.example.net/pacing"


def _log(name="log.example.net"):
    keys = generate_identity(domain=name)
    return keys, Signer.from_keypair(keys)


def _trusted(keys, head, **more):
    return TrustedLog(public_key=keys.public_key_jwk, log_id=LOG_ID, head=head, **more)


def test_a_head_needs_both_signatures():
    keys, signer = _log()
    log = TransparencyLog()
    log.append({"id": "one"})
    head = sign_tree_head(signer, log, log_id=LOG_ID)
    mldsa = signer.public_key_mldsa_multikey()
    assert _trusted(keys, head, mldsa_public_key=mldsa).current_size() == 1

    one = {**head, "proof": head["proof"][0]}
    changed = copy.deepcopy(head)
    value = changed["proof"][1]["proofValue"]
    changed["proof"][1]["proofValue"] = value[:50] + ("A" if value[50] != "A" else "B") + value[51:]
    other = _log()[1].public_key_mldsa_multikey()
    assert _trusted(keys, one, mldsa_public_key=mldsa).current_size() is None
    assert _trusted(keys, changed, mldsa_public_key=mldsa).current_size() is None
    assert _trusted(keys, head, mldsa_public_key=other).current_size() is None
    assert _trusted(keys, head).current_size() is None


def test_an_older_head_is_read_with_the_opt_out_alone():
    keys, signer = _log()
    log = TransparencyLog()
    log.append({"id": "one"})
    head = sign_tree_head(signer, log, log_id=LOG_ID, post_quantum=False)
    assert _trusted(keys, head).current_size() is None
    assert _trusted(keys, head, require_post_quantum=False).current_size() == 1
