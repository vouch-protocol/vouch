"""
Tests for root-identity recovery by Shamir secret sharing (vouch.identity.recovery).

The model: split a root identity's seed into n shares so any t reconstruct it and
fewer reveal nothing. Recovery rebuilds the exact same key (the seed is
deterministic), proven by signing with the recovered key and verifying against
the original public key.
"""

import base64
import json
import os

import pytest

from vouch.keys import IdentityError, KeyManager
from vouch.identity.recovery import SHARE_PREFIX
from vouch import Verifier, generate_identity, Signer
from vouch.identity.recovery import combine_shares, recover_identity, split_identity, split_secret


# ---------------------------------------------------------------------------
# Byte-level Shamir
# ---------------------------------------------------------------------------


def test_split_and_combine_roundtrip():
    secret = os.urandom(32)
    shares = split_secret(secret, threshold=3, shares=5)
    assert len(shares) == 5
    # Any 3 of the 5 reconstruct.
    assert combine_shares(shares[:3]) == secret
    assert combine_shares(shares[2:5]) == secret
    assert combine_shares([shares[0], shares[2], shares[4]]) == secret
    # All 5 also reconstruct.
    assert combine_shares(shares) == secret


def test_threshold_minus_one_does_not_reveal_secret():
    secret = os.urandom(32)
    shares = split_secret(secret, threshold=3, shares=5)
    # Two shares (below threshold) must not yield the secret.
    assert combine_shares(shares[:2]) != secret


def test_two_of_two():
    secret = b"a-32-byte-seed-for-shamir-test!!"
    shares = split_secret(secret, threshold=2, shares=2)
    assert combine_shares(shares) == secret


def test_invalid_parameters():
    with pytest.raises(ValueError):
        split_secret(b"", threshold=2, shares=3)
    with pytest.raises(ValueError):
        split_secret(b"x", threshold=1, shares=3)  # threshold must be >= 2
    with pytest.raises(ValueError):
        split_secret(b"x", threshold=4, shares=3)  # threshold > shares


def test_combine_rejects_inconsistent_shares():
    secret = os.urandom(16)
    shares = split_secret(secret, threshold=2, shares=3)
    with pytest.raises(ValueError):
        combine_shares([shares[0], shares[0]])  # duplicate index
    with pytest.raises(ValueError):
        combine_shares([shares[0], shares[1][:5]])  # inconsistent length


# ---------------------------------------------------------------------------
# Identity recovery
# ---------------------------------------------------------------------------


def test_split_and_recover_identity_signs_identically():
    keys = generate_identity("root.example")
    shares = split_identity(keys, threshold=2, shares=3)
    assert len(shares) == 3

    recovered = recover_identity(shares[:2], did=keys.did)
    assert recovered.did == keys.did
    # The recovered key is the original key: a credential it signs verifies
    # against the ORIGINAL public key.
    signer = Signer(private_key=recovered.private_key_jwk, did=recovered.did)
    cred = signer.sign(action="read", target="t", resource="https://x/y")
    ok, _ = Verifier.verify(cred, public_key=keys.public_key_jwk)
    assert ok
    # The public key material matches (compare the JWK 'x', not the serialized
    # string, which can differ by jwcrypto version).
    assert json.loads(recovered.public_key_jwk)["x"] == json.loads(keys.public_key_jwk)["x"]


def test_recover_from_private_jwk_string():
    keys = generate_identity("root.example")
    shares = split_identity(keys.private_key_jwk, threshold=2, shares=3)
    recovered = recover_identity([shares[0], shares[2]])
    assert json.loads(recovered.public_key_jwk)["x"] == json.loads(keys.public_key_jwk)["x"]


def test_too_few_shares_does_not_recover_identity():
    keys = generate_identity("root.example")
    shares = split_identity(keys, threshold=3, shares=5)
    with pytest.raises(ValueError, match="needs 3 shares"):
        recover_identity(shares[:2])


# ---------------------------------------------------------------------------
# Backups carry the whole identity, post-quantum key included
# ---------------------------------------------------------------------------


def _pq_identity():
    pytest.importorskip("pqcrypto")
    return generate_identity("root.example", post_quantum=True)


def test_post_quantum_key_survives_recovery():
    keys = _pq_identity()
    shares = split_identity(keys, threshold=2, shares=3)
    assert all(s.startswith(SHARE_PREFIX) for s in shares)
    for subset in ([0, 1], [1, 2], [2, 0], [0, 1, 2]):
        recovered = recover_identity([shares[i] for i in subset])
        assert recovered.did == keys.did
        assert recovered.private_key_jwk == keys.private_key_jwk
        (original,) = keys.additional_keys
        (back,) = recovered.additional_keys
        assert (back.id, back.alg, back.public_key, back.private_key) == (
            original.id,
            original.alg,
            original.public_key,
            original.private_key,
        )


def test_recovered_identity_saves_and_loads_with_both_keys(tmp_path):
    keys = _pq_identity()
    shares = split_identity(keys, threshold=2, shares=3)
    recovered = recover_identity(shares[1:])
    km = KeyManager(str(tmp_path))
    km.create_identity(recovered, password="pw")
    loaded = km.load_identity(keys.did, "pw")
    assert loaded.mldsa44_keypair() == keys.mldsa44_keypair()


def test_did_comes_from_the_shares_and_must_match():
    keys = generate_identity("root.example")
    shares = split_identity(keys, threshold=2, shares=2)
    assert recover_identity(shares).did == "did:web:root.example"
    assert recover_identity(shares, did="did:web:root.example").did == "did:web:root.example"
    with pytest.raises(ValueError, match="are for did:web:root.example"):
        recover_identity(shares, did="did:web:other.example")


def test_did_from_the_caller_when_the_shares_carry_none():
    keys = generate_identity()
    shares = split_identity(keys.private_key_jwk, threshold=2, shares=3)
    # With no DID anywhere, the identity is named by the did:key of its key.
    assert recover_identity(shares[:2]).did.startswith("did:key:z6Mk")
    assert recover_identity(shares[:2], did="").did.startswith("did:key:z6Mk")
    assert recover_identity(shares[:2], did="did:web:x.example").did == "did:web:x.example"


@pytest.mark.parametrize("position", [-1, 40, 20, 10])
def test_any_damaged_byte_is_caught(position):
    keys = generate_identity("root.example")
    shares = split_identity(keys, threshold=2, shares=3)
    raw = bytearray(base64.b64decode(shares[1][len(SHARE_PREFIX) :]))
    raw[position] ^= 0x01
    damaged = SHARE_PREFIX + base64.b64encode(bytes(raw)).decode()
    with pytest.raises(ValueError):
        recover_identity([shares[0], damaged])


def test_lowered_threshold_in_a_share_is_caught():
    keys = generate_identity("root.example")
    shares = split_identity(keys, threshold=3, shares=3)
    edited = []
    for share in shares[:2]:
        raw = bytearray(base64.b64decode(share[len(SHARE_PREFIX) :]))
        raw[8] = 2
        edited.append(SHARE_PREFIX + base64.b64encode(bytes(raw)).decode())
    with pytest.raises(ValueError, match="damaged or altered"):
        recover_identity(edited)


def test_shares_from_different_backups_are_refused():
    first = split_identity(generate_identity("a.example"), threshold=2, shares=3)
    second = split_identity(generate_identity("a.example"), threshold=2, shares=3)
    with pytest.raises(ValueError, match="different backups"):
        recover_identity([first[0], second[1]])
    with pytest.raises(ValueError, match="twice"):
        recover_identity([first[0], first[0]])


def test_old_shares_still_recover_the_ed25519_key():
    keys = generate_identity("root.example")
    seed = base64.urlsafe_b64decode(json.loads(keys.private_key_jwk)["d"] + "==")
    old = [base64.b64encode(s).decode() for s in split_secret(seed, threshold=2, shares=3)]
    recovered = recover_identity(old[1:], did=keys.did)
    assert recovered.private_key_jwk == keys.private_key_jwk
    with pytest.raises(ValueError, match="different backups"):
        recover_identity([old[0], split_identity(keys, threshold=2, shares=2)[0]])


def test_damaged_post_quantum_key_is_refused_on_split():
    keys = _pq_identity()
    keys.additional_keys[0].private_key = b"\x00" * len(keys.additional_keys[0].private_key)
    with pytest.raises(ValueError):
        split_identity(keys, threshold=2, shares=2)


def test_agent_backup_keeps_the_post_quantum_key():
    from vouch import AgentIdentity

    keys = _pq_identity()
    agent = AgentIdentity.from_keypair(keys, allow_key_export=True)
    recovered = recover_identity(split_identity(agent, threshold=2, shares=3)[:2])
    assert recovered.mldsa44_keypair() == keys.mldsa44_keypair()


def test_split_refuses_what_recovery_would_refuse():
    keys = _pq_identity()
    twice = generate_identity("root.example")
    twice.additional_keys = [keys.additional_keys[0], keys.additional_keys[0]]
    with pytest.raises(ValueError, match="repeats a key"):
        split_identity(twice, threshold=2, shares=2)
    unknown = generate_identity("root.example")
    unknown.other_keys = [{"id": "#key-3", "alg": "X-1", "public_key": "z1", "private_key": "AA=="}]
    with pytest.raises(ValueError, match="does not know"):
        split_identity(unknown, threshold=2, shares=2)
    with pytest.raises(ValueError):
        split_identity(generate_identity(), threshold=2.5, shares=3)


def test_post_quantum_key_is_checked_and_backed_up_without_pqcrypto(monkeypatch):
    from vouch.crypto import data_integrity_hybrid

    keys = _pq_identity()

    def missing():
        raise ImportError("no pqcrypto")

    # Checking a key recomputes its public half, which needs no package: a
    # backup can be made, and recovered, where pqcrypto is not installed.
    monkeypatch.setattr(data_integrity_hybrid, "_import_pqcrypto", missing)
    shares = split_identity(keys, threshold=2, shares=3)
    assert recover_identity(shares[:2]).mldsa44_keypair() == keys.mldsa44_keypair()
    # A damaged key is still refused without it.
    damaged = bytearray(keys.additional_keys[0].private_key)
    damaged[-1] ^= 0x01  # inside t0
    keys.additional_keys[0].private_key = bytes(damaged)
    with pytest.raises(ValueError, match="does not match"):
        split_identity(keys, threshold=2, shares=2)


def test_damage_in_the_signing_only_part_of_the_key_is_caught():
    keys = _pq_identity()
    key = keys.additional_keys[0]
    damaged = bytearray(key.private_key)
    damaged[100] ^= 0xFF  # inside tr, used only when signing
    key.private_key = bytes(damaged)
    with pytest.raises(IdentityError, match="does not match"):
        from vouch.keys import _check_stored_key

        _check_stored_key(key)


def test_index_zero_is_never_a_share():
    with pytest.raises(ValueError, match="index 0"):
        combine_shares([bytes([0]) + b"x" * 4, bytes([1]) + b"y" * 4])


_VECTOR = os.path.join(os.path.dirname(__file__), "..", "test-vectors", "recovery", "vector.json")


@pytest.mark.parametrize("case", json.load(open(_VECTOR))["cases"], ids=lambda c: c["name"])
def test_recovery_vector(case):
    shares, did = case["input"]["shares"], case["input"]["did"] or None
    if case["expected"].get("error"):
        with pytest.raises(ValueError):
            recover_identity(shares, did=did)
        return
    if case["expected"]["keys"]:
        pytest.importorskip("pqcrypto")
    assert isinstance(case["expected"]["did"], str)
    recovered = recover_identity(shares, did=did)
    want = case["expected"]
    assert recovered.did == want["did"]
    seed = base64.urlsafe_b64decode(json.loads(recovered.private_key_jwk)["d"] + "==")
    assert base64.b64encode(seed).decode() == want["seed"]
    x = base64.urlsafe_b64decode(json.loads(recovered.public_key_jwk)["x"] + "==")
    assert base64.b64encode(x).decode() == want["public_key"]
    assert [
        {
            "id": k.id,
            "alg": k.alg,
            "public_key": k.public_key,
            "private_key": base64.b64encode(k.private_key).decode(),
        }
        for k in recovered.additional_keys
    ] == want["keys"]


def test_old_shares_need_the_did():
    keys = generate_identity("root.example")
    seed = base64.urlsafe_b64decode(json.loads(keys.private_key_jwk)["d"] + "==")
    old = [base64.b64encode(s).decode() for s in split_secret(seed, threshold=2, shares=3)]
    for did in (None, ""):
        with pytest.raises(ValueError, match="pass the DID"):
            recover_identity(old[:2], did=did)


def _shares_over(body, threshold=2, shares=2):
    """Shares over any backup body J, with a good check value, as a splitter
    would make them."""
    import hashlib

    pieces = split_secret(hashlib.sha256(body).digest() + body, threshold=threshold, shares=shares)
    set_id = b"\x22" * 8
    return [
        SHARE_PREFIX + base64.b64encode(set_id + bytes([threshold]) + p).decode() for p in pieces
    ]


_SEED_TEXT = base64.b64encode(b"\x07" * 32).decode()


@pytest.mark.parametrize(
    "body, reason",
    [
        (b'{"keys":[],"seed":', "it is not valid JSON text"),
        (b'{"keys":[],"seed":"' + _SEED_TEXT.encode() + b'","v":2', "it is not valid JSON text"),
        (b'{"keys":[],"seed":"\xff\xfe","v":2}', "it is not valid JSON text"),
        (b'{"keys":[],"n":' + b"7" * 5000 + b',"v":2}', "it is not valid JSON text"),
        (b'{"keys":[],"n":NaN,"v":2}', "it is not valid JSON text"),
        (b'{"keys":[],"n":-Infinity,"v":2}', "it is not valid JSON text"),
        (b'{"keys":[],"n":1e400,"v":2}', "it is not valid JSON text"),
        (b'{"keys":[],"n":"\\ud800","v":2}', "it is not valid JSON text"),
        (
            b'{"keys":' + b"[" * 64 + b"]" * 64 + b"}",
            "it is nested too deeply (more than 64 levels)",
        ),
        (
            b'{"keys":' + b"[" * 3000 + b"]" * 3000 + b"}",
            "it is nested too deeply (more than 64 levels)",
        ),
        (b"[" * 70 + b"\xff", "it is nested too deeply (more than 64 levels)"),
        (b'{"v": 2}', "it is not in canonical form"),
    ],
)
def test_a_broken_backup_body_gets_a_fixed_reason(body, reason):
    with pytest.raises(ValueError) as error:
        recover_identity(_shares_over(body))
    text = str(error.value)
    assert text == f"the recovered backup cannot be read: {reason}"
    # Nothing from the JSON parser itself shows through.
    for internal in ("Expecting", "line 1", "char ", "Exceeds the limit", "codec", "recursion"):
        assert internal not in text


def test_a_backup_at_the_depth_limit_is_read_past_the_scan():
    # 64 levels pass the scan; the body is then refused for what it holds.
    body = b'{"keys":' + b"[" * 63 + b"]" * 63 + b',"seed":"' + _SEED_TEXT.encode() + b'","v":2}'
    with pytest.raises(ValueError) as error:
        recover_identity(_shares_over(body))
    assert "nested too deeply" not in str(error.value)
