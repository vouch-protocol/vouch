"""Signed records: exact numbers, the right owner, the right kind.

Each check on a signed record (an audit trail, a head, an export, an oversight
attestation, an outcome commitment or attestation, a log's tree head or
receipt) looks at the record's kind, ties the proof to the party the record
names, and reads every number exactly. ``test-vectors/compat-4.4.1`` holds the
same records as the published 4.4.1 package made them: they keep verifying.
"""

import copy
import errno
import hashlib
import json
import os
import subprocess
import sys
import textwrap
import threading
import time
import types
from datetime import datetime, timezone
from pathlib import Path

import pytest

from vouch import Signer, generate_identity, verify
from vouch.accountability import audit_trail as at
from vouch.accountability import history
from vouch.accountability import outcomes as oc
from vouch.accountability import transparency as tl
from vouch.accountability.flight_recorder import EventType, FlightRecorder
from vouch.crypto import data_integrity, data_integrity_hybrid, jcs, merkle
from vouch.heartbeat.intent import ReasonedActionError
from vouch.profiles import reasoning
from vouch.profiles.reasoning import caveats

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None

# The Windows lock tests play the Windows calls with the Linux ones.
plays_windows_lock = pytest.mark.skipif(
    fcntl is None, reason="plays the Windows lock with the Linux one"
)

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "test-vectors"
NUMBERS = json.loads((VECTORS / "exact-numbers" / "vector.json").read_text(encoding="utf-8"))
MADE = json.loads((VECTORS / "compat-4.4.1" / "records.json").read_text(encoding="utf-8"))

BIG = 100000000000000000001
OTHER = 100000000000000000007  # the same double as BIG
RANGE = "outside the 64-bit range, so it has no exact JSON reading"
TERMS = {"method": "market", "resolutionCriteria": "price at expiry"}
AT = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)


def identity(domain=None):
    keys = generate_identity(domain=domain) if domain else generate_identity()
    return keys, Signer(private_key=keys.private_key_jwk, did=keys.did)


@pytest.fixture(scope="module", params=["did:web", "did:key"])
def owner(request):
    return identity("agent.example.com" if request.param == "did:web" else None)


@pytest.fixture(scope="module")
def other():
    return identity("other.example.com")


def lossy_proof(document, signer, method=None):
    """A proof over the RFC 8785 form of ``document``, made here without the
    library's checks: what software that does not check numbers would sign."""
    proof = {
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "created": "2026-12-01T09:00:00Z",
        "verificationMethod": method or signer.verification_method_id(),
        "proofPurpose": "assertionMethod",
    }
    config = dict(proof)
    if "@context" in document:
        config["@context"] = document["@context"]
    body = {k: v for k, v in document.items() if k != "proof"}
    digest = hashlib.sha256(jcs.canonicalize(config)).digest()
    digest += hashlib.sha256(jcs.canonicalize(body)).digest()
    from vouch.crypto.multikey import _b58encode

    proof["proofValue"] = "z" + _b58encode(signer._raw_priv.sign(digest))
    return dict(body, proof=proof)


def claiming(document, member, did, signer, method=None):
    """``document`` with ``member`` set to another party, signed by ``signer``."""
    body = {k: v for k, v in document.items() if k != "proof"}
    body[member] = did
    body["proof"] = data_integrity.build_proof(
        body, signer._raw_priv, method or signer.verification_method_id()
    )
    return body


# ---------------------------------------------------------------------------
# Exact numbers: proofs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", NUMBERS["cases"], ids=lambda c: c["name"])
def test_a_proof_covers_only_exact_whole_numbers(case):
    document = json.loads(case["document"])
    unsigned = json.loads(case["unsigned"])
    key = NUMBERS["publicKeyMultibase"]
    from vouch.verifier import _coerce_ed25519_public_key

    public = _coerce_ed25519_public_key(key)
    signer = identity()[1]

    def sign():
        return data_integrity.build_proof(unsigned, signer._raw_priv, NUMBERS["verificationMethod"])

    if case["accepted"]:
        assert data_integrity.verify_proof(document, public) is True
        if case.get("plainNumberMessage") and abs(unsigned["credentialSubject"]["n"]) < 1e21:
            # json.loads reads 1e+20 as a float, a double, so the record keeps
            # verifying. A new one is not signed with it, as in JavaScript
            # and Go: RFC 8785 writes it as the whole number. From 1e+21 up
            # RFC 8785 keeps the exponent, and Python signs it as before.
            with pytest.raises(ValueError) as refused:
                sign()
            assert str(refused.value) == case["plainNumberMessage"]
            return
        assert sign()["proofValue"].startswith("z")
        return
    with pytest.raises(ValueError) as refused:
        data_integrity.verify_proof(document, public)
    assert str(refused.value) == case["message"]
    if not case.get("proofOnly"):
        for attempt in (
            sign,
            lambda: data_integrity.hash_data(unsigned, document["proof"]),
            lambda: data_integrity.legacy_proof_digest(unsigned, document["proof"]),
            lambda: data_integrity.content_digest(unsigned),
        ):
            with pytest.raises(ValueError) as refused:
                attempt()
            assert str(refused.value) == case["message"]


def test_the_message_is_the_one_signer_sign_uses():
    signer = identity()[1]
    intent = {"action": "pay", "target": "bank", "resource": "pay/bob"}
    with pytest.raises(ValueError) as refused:
        signer.sign(dict(intent, amount=BIG))
    assert str(refused.value).endswith(f"the whole number {BIG} is {RANGE}")


def test_a_record_and_a_proof_give_one_message():
    from vouch import _corecall

    for case in NUMBERS["cases"]:
        unsigned = json.loads(case["unsigned"])
        if case.get("plainNumberMessage") and abs(unsigned["credentialSubject"]["n"]) < 1e21:
            _corecall.check_whole_numbers(unsigned)
            with pytest.raises(ValueError) as refused:
                _corecall.check_whole_numbers(unsigned, floats=True)
            assert str(refused.value) == case["plainNumberMessage"]
            continue
        if case["accepted"] or case.get("proofOnly"):
            _corecall.check_whole_numbers(unsigned)
            continue
        with pytest.raises(ValueError) as refused:
            _corecall.check_whole_numbers(unsigned)
        assert str(refused.value) == case["message"]
    # A long number is shown by its first 40 characters, the sign included,
    # even one too long for Python to write.
    keys, signer = identity()
    shown = [
        (10**59 + 1, str(10**59 + 1)[:40]),
        (-(10**59) - 1, str(-(10**59) - 1)[:40]),
        (10**400, "1" + "0" * 39),
        (10**5000, "1" + "0" * 39),
        (-(10**5000) - 7, "-1" + "0" * 38),
    ]
    for n, digits in shown:
        document = {"@context": ["https://www.w3.org/ns/credentials/v2"], "a": [1, {"n": n}]}
        with pytest.raises(ValueError) as record:
            _corecall.check_whole_numbers(document)
        message = f"the whole number {digits} is outside the 64-bit range"
        assert str(record.value).startswith(message)
        unsigned = {
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "proofPurpose": "assertionMethod",
            "verificationMethod": f"{keys.did}#key-1",
        }
        signed = dict(document, proof=dict(unsigned, proofValue="z1"))
        method = f"{keys.did}#key-1"
        for refuse, given in (
            (data_integrity.content_digest, (document,)),
            (data_integrity.hash_data, (document, unsigned)),
            (data_integrity.build_proof, (document, signer._raw_priv, method)),
            (data_integrity.verify_proof, (signed, signer._raw_priv.public_key())),
        ):
            with pytest.raises(ValueError) as proof:
                refuse(*given)
            assert str(proof.value) == str(record.value)


def test_a_document_that_holds_itself_is_refused_at_once():
    from vouch import _corecall

    keys, signer = identity()
    document: dict = {"@context": ["https://www.w3.org/ns/credentials/v2"], "a": []}
    document["a"].append(document)
    deep: list = []
    for _ in range(600):
        deep = [deep]
    method = f"{keys.did}#key-1"
    unsigned = {"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022"}
    for value in (document, {"d": deep}):
        with pytest.raises(ValueError, match="nested too deeply"):
            _corecall.check_whole_numbers(value)
        for refuse, given in (
            (data_integrity.content_digest, (value,)),
            (data_integrity.hash_data, (value, unsigned)),
            (data_integrity.build_proof, (value, signer._raw_priv, method)),
            (data_integrity.verify_proof, (dict(value, proof={}), signer._raw_priv.public_key())),
        ):
            with pytest.raises(ValueError):
                refuse(*given)
    # A wide number before the deep part is still named.
    with pytest.raises(ValueError, match="outside the 64-bit range"):
        _corecall.check_whole_numbers([2**64, deep])


def test_a_proof_set_covers_only_exact_whole_numbers():
    from vouch.verifier import _coerce_ed25519_public_key

    public = _coerce_ed25519_public_key(NUMBERS["publicKeyMultibase"])
    for case in NUMBERS["cases"]:
        if case["accepted"]:
            continue
        document = json.loads(case["document"])
        document["proof"] = [document["proof"], dict(document["proof"])]
        with pytest.raises(ValueError, match="outside the 64-bit range"):
            data_integrity_hybrid.verify_proof_set(document, ed25519_public_key=public)


def test_verify_refuses_a_credential_signed_elsewhere_with_such_a_number():
    keys, signer = identity()
    credential = signer.sign(
        {"action": "pay", "target": "bank", "resource": "pay/bob", "memo": 1},
    )
    assert verify(credential, trusted_root=[keys.did], replay_store=False).valid
    credential["credentialSubject"]["intent"]["memo"] = BIG
    signed = lossy_proof(credential, signer)
    for given in (signed, json.dumps(signed), json.dumps(signed).encode()):
        assert not verify(given, trusted_root=[keys.did], replay_store=False).valid
    # A record that holds the double 1e20 keeps verifying. A new one is not
    # signed with it, as in JavaScript and Go: RFC 8785 writes it as the
    # whole number.
    as_text = copy.deepcopy(signed)
    as_text["credentialSubject"]["intent"]["memo"] = 1e20
    assert verify(as_text, trusted_root=[keys.did], replay_store=False).valid
    with pytest.raises(ValueError, match="the whole number 100000000000000000000 is outside"):
        signer.sign({"action": "pay", "target": "bank", "resource": "pay/bob", "memo": 1e20})


def test_a_passport_uri_reads_numbers_exactly():
    from vouch.profiles.robotics import passport as pp
    from vouch.verifier import _coerce_ed25519_public_key

    key = _coerce_ed25519_public_key(NUMBERS["publicKeyMultibase"])
    assert len(NUMBERS["passportUris"]) > 2
    for case in NUMBERS["passportUris"]:
        if case["accepted"]:
            assert isinstance(pp.decode_passport(case["uri"]), dict)
            continue
        with pytest.raises(pp.PassportError) as refused:
            pp.decode_passport(case["uri"])
        assert str(refused.value).endswith(case["message"])
        assert pp.verify_passport(case["uri"], key) == (False, None)


def test_canonicalization_alone_still_follows_rfc_8785():
    assert jcs.canonicalize({"n": 10**21 - 1}) == b'{"n":1e+21}'


# ---------------------------------------------------------------------------
# Exact numbers: records
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "metadata", [{"wei": BIG}, {"a": [{"b": -(2**63) - 1}]}, {"n": 2**64}, {"t": (1, BIG)}]
)
def test_a_trail_refuses_a_whole_number_past_64_bits(tmp_path, metadata):
    for trail in (at.AuditTrail(), at.AuditTrail(str(tmp_path / "t.jsonl"))):
        trail.append("first", metadata={"n": 2**64 - 1, "f": 1e21})
        with pytest.raises(ValueError, match="outside the 64-bit range"):
            trail.append("pay", metadata=metadata)
        assert len(trail) == 1
    reopened = at.AuditTrail(str(tmp_path / "t.jsonl"))
    assert len(reopened) == 1
    reopened.append("pay", metadata={"wei": str(BIG)})


@pytest.mark.parametrize("value", [1e20, 2.0**64, -(2.0**63) - 4096, -9.99e20])
def test_a_trail_takes_only_what_its_export_can_sign(tmp_path, value):
    """A float such as 1e20 is refused when written, as the export refuses
    it when signed. A trail that already holds one still opens."""
    keys, signer = identity()
    path = tmp_path / "t.jsonl"
    for trail in (at.AuditTrail(), at.AuditTrail(str(path))):
        trail.append("first", metadata={"f": 1e21, "g": 1.5e19})
        with pytest.raises(
            ValueError, match="^entry_malformed: the whole number .* outside the 64-bit range"
        ):
            trail.append("pay", metadata={"wei": value})
        with pytest.raises(ValueError, match="outside the 64-bit range"):
            trail.append("pay", metadata={"a": [{"b": (1, value)}]})
        assert len(trail) == 1
        assert at.verify_export(at.signed_export(trail, signer), keys.public_key_jwk)[0]
    assert path.read_text().count("\n") == 1
    # A line written before, by software that did not check, still opens.
    old = tmp_path / "old.jsonl"
    old.write_text(json.dumps(lossy_trail(value)) + "\n")
    opened = at.AuditTrail(str(old))
    assert len(opened) == 1
    # Its signed export is refused.
    with pytest.raises(ValueError, match="outside the 64-bit range"):
        at.signed_export(opened, signer)


@pytest.mark.parametrize(
    "index, edit",
    [
        (0, lambda e: e.__setitem__("approved_by", "did:web:cfo.example")),
        (0, lambda e: e.pop("prev_hash")),
        (1, lambda e: e.__setitem__("metadata", None)),
        (1, lambda e: e.__setitem__("actor", None)),
        (1, lambda e: e.pop("entry_hash")),
    ],
)
def test_an_export_holds_only_what_its_entry_hashes_cover(owner, other, index, edit):
    """Each exported entry is exactly what the writer wrote: a member no entry
    hash covers, a default left for the reader to fill in, or a null is refused,
    even when the exporter signs the export again."""
    keys, signer = owner
    auditor_keys, auditor = other
    trail = at.AuditTrail()
    trail.append("pay", actor=signer.did, metadata={"amount": "5"})
    trail.append("read", actor=signer.did, metadata={"n": 1})
    head = at.signed_head(trail, auditor)
    export = at.signed_export(trail, signer)
    assert at.verify_export(export, keys.public_key_jwk) == (True, [])
    changed = copy.deepcopy(export)
    del changed["proof"]
    edit(changed["entries"][index])
    changed["proof"] = data_integrity.build_proof(
        changed, signer._raw_priv, signer.verification_method_id()
    )
    assert at.verify_export(changed, keys.public_key_jwk) == (False, [f"entry_malformed:{index}"])
    # The honest export still matches the auditor's head.
    entries = [at.AuditEntry.from_dict(e) for e in export["entries"]]
    assert at.verify_against_head(entries, head, auditor_keys.public_key_jwk) == (True, [])


def lossy_trail(value):
    """A trail of one entry as software that does not check numbers writes it."""
    entry = {
        "seq": 0,
        "timestamp": "2026-12-01T09:00:00Z",
        "action": "pay",
        "metadata": {"wei": value},
        "prev_hash": at.GENESIS_HASH,
    }
    entry["entry_hash"] = hashlib.sha256(jcs.canonicalize(entry)).hexdigest()
    return entry


def test_a_trail_with_such_a_number_does_not_open(tmp_path, owner):
    keys, signer = owner
    signed_entry, edited = lossy_trail(BIG), dict(lossy_trail(OTHER))
    assert signed_entry["entry_hash"] == edited["entry_hash"]
    head = {
        "@context": at.CONTEXT,
        "type": at.TRAIL_HEAD_TYPE,
        "count": 1,
        "head": signed_entry["entry_hash"],
        "signedBy": signer.did,
        "signedAt": "2026-12-01T09:00:00Z",
    }
    head = lossy_proof(head, signer)
    export = {
        "@context": at.CONTEXT,
        "type": at.TRAIL_EXPORT_TYPE,
        "count": 1,
        "head": signed_entry["entry_hash"],
        "exportedBy": signer.did,
        "exportedAt": "2026-12-01T09:00:00Z",
        "entries": [signed_entry],
    }
    export = lossy_proof(export, signer)
    for entry in (signed_entry, edited):
        path = tmp_path / "t.jsonl"
        path.write_text(json.dumps(entry) + "\n", encoding="utf-8")
        with pytest.raises(ValueError, match="outside the 64-bit range"):
            at.AuditTrail(str(path))
        with pytest.raises(ValueError, match="outside the 64-bit range"):
            at.load_trail(str(path))
        by_hand = at.AuditEntry(
            seq=0,
            timestamp=entry["timestamp"],
            action="pay",
            metadata=entry["metadata"],
            entry_hash=entry["entry_hash"],
        )
        assert at.verify_entries([by_hand]) == (False, 0)
        ok, reasons = at.verify_against_head([by_hand], head, keys.public_key_jwk)
        assert not ok and "chain_broken_at_seq:0" in reasons
        assert not at.verify_export(dict(export, entries=[entry]), keys.public_key_jwk)[0]
        records = history.build_history(
            signer.did,
            audit_trails=[str(path)],
            audit_heads=[dict(head)],
            audit_head_key=keys.public_key_jwk,
        )
        assert [r.status for r in records if r.status == history.VERIFIED] == []


def test_a_pacing_commitment_opens_only_for_the_exact_value():
    """A pacing commitment hashes every number exactly: a whole number past 64
    bits is refused when committed and when revealed, so two values never
    open one commitment."""
    from vouch.profiles.pacing import _common, dissent

    blinding = b"b" * 16
    for value in (BIG, -(2**63) - 1, 2**64, [1, {"x": BIG}]):
        concern = {"claim": "loss", "amount": value}
        with pytest.raises(_common.PacingError, match="no exact JSON form") as refused:
            _common.blinded_commitment(concern, blinding)
        assert str(BIG) not in str(refused.value)
        with pytest.raises(ValueError, match="outside the 64-bit range"):
            _common.digest_of(concern)
        with pytest.raises(ValueError, match="outside the 64-bit range"):
            _common.digest_bytes(concern)
    # A commitment made by software that rounds the number: no reveal opens it.
    lossy = jcs.canonicalize({"claim": "loss", "amount": BIG})
    payload = b"vouch-pacing-commitment\x00" + blinding + b"\x00" + lossy
    made = _common.mb64(hashlib.sha256(payload).digest())
    for revealed in (BIG, OTHER):
        got = dissent.verify_release(
            {"claim": "loss", "amount": revealed}, blinding, {"commitment": made}
        )
        assert got == [dissent.REASON_COMMITMENT_MISMATCH]
    # Every other value hashes to the same bytes as before.
    for value in ({"claim": "loss", "amount": 2**64 - 1}, {"x": 1.5, "y": 1e20}, [None, "a"]):
        before = b"vouch-pacing-commitment\x00" + blinding + b"\x00" + jcs.canonicalize(value)
        assert _common.blinded_commitment(value, blinding) == _common.mb64(
            hashlib.sha256(before).digest()
        )
        assert _common.digest_bytes(value) == hashlib.sha256(jcs.canonicalize(value)).digest()


def test_outcomes_refuse_a_whole_number_past_64_bits(owner):
    keys, signer = owner
    for private in (False, True):
        with pytest.raises(ValueError, match="outside the 64-bit range"):
            oc.commit_outcome(signer, claim={"price": BIG}, settlement=TERMS, private=private)
    with pytest.raises(ValueError, match="outside the 64-bit range"):
        oc.commit_outcome(signer, claim={"a": 1}, settlement=dict(TERMS, cap=BIG))
    commitment, secret = oc.commit_outcome(
        signer, claim={"price": 7}, settlement=TERMS, private=True
    )
    with pytest.raises(ValueError, match="outside the 64-bit range"):
        oc.attest_outcome(signer, commitment=commitment, outcome={"price": BIG}, secret=secret)
    signed = copy.deepcopy(oc.commit_outcome(signer, claim={"price": 7}, settlement=TERMS)[0])
    for value in (BIG, OTHER):
        signed["credentialSubject"]["claim"] = {"price": value}
        signed["credentialSubject"]["commitment"]["digest"] = oc._mb64(
            hashlib.sha256(jcs.canonicalize({"price": BIG})).digest()
        )
        ok, subject, reasons = oc.verify_commitment_reasons(
            lossy_proof(signed, signer), keys.public_key_jwk
        )
        assert (ok, subject, reasons) == (False, None, ["proof_malformed"])


def test_a_log_entry_refuses_a_whole_number_past_64_bits(owner):
    _, signer = owner
    log = tl.TransparencyLog()
    with pytest.raises(ValueError, match="outside the 64-bit range"):
        log.append({"wei": BIG})
    assert log.size == 0
    log.append({"wei": str(BIG)})
    lossy = hashlib.sha256(jcs.canonicalize({"wei": BIG})).digest()
    log.append_digest(lossy)
    sth = tl.sign_tree_head(signer, log, log_id="log")
    key = signer.get_public_key_multikey()
    proof = log.inclusion_proof(1)
    assert tl.check_inclusion(lossy, 1, sth, proof, log_public_key=key) is None
    for value in (BIG, OTHER):
        refused = tl.check_inclusion({"wei": value}, 1, sth, proof, log_public_key=key)
        assert refused == tl.REASON_INCLUSION_FAILED


def test_reasoned_actions_and_capabilities_refuse_such_a_number(owner):
    keys, signer = owner
    intent = {"action": "pay", "target": "bank", "resource": "pay/bob"}
    anchor = reasoning.evidence_anchor("price", "urn:x", evidence={"p": 1})
    good = reasoning.sign_reasoned_action(
        signer, intent=intent, justification=reasoning.build_justification(intent, [anchor])
    )
    assert reasoning.check_reasoned_action(good, keys.public_key_jwk) is None
    wide = dict(intent, amount=BIG)
    # The reasoning module raises its own error class, with the core's message.
    with pytest.raises((ValueError, ReasonedActionError), match="outside the 64-bit range"):
        reasoning.sign_reasoned_action(
            signer, intent=wide, justification=reasoning.build_justification(wide, [anchor])
        )
    signed = copy.deepcopy(good)
    signed["credentialSubject"]["intent"]["amount"] = BIG
    signed = lossy_proof(signed, signer)
    for value in (BIG, OTHER):
        signed["credentialSubject"]["intent"]["amount"] = value
        assert reasoning.check_reasoned_action(signed, keys.public_key_jwk) is not None

    with pytest.raises(ValueError, match="outside the 64-bit range"):
        caveats.build_capability(
            signer,
            to="did:web:end.example",
            attenuation={"action": "refund"},
            caveats=[caveats.value_ceiling("cap", limit=BIG)],
        )
    # A float that is such a whole number is refused when signed, as in
    # JavaScript and Go: RFC 8785 writes it with every digit.
    with pytest.raises(ValueError, match="the whole number 100000000000000000000 is outside"):
        caveats.build_capability(
            signer,
            to="did:web:end.example",
            attenuation={"action": "refund"},
            caveats=[caveats.value_ceiling("cap", limit=1e20)],
        )
    link = caveats.build_capability(
        signer,
        to="did:web:end.example",
        attenuation={"action": "refund"},
        caveats=[caveats.value_ceiling("cap", limit=1.5e19)],
    )
    context = {"action": "refund", "amount": 5}
    resolver = {signer.did: keys.public_key_jwk}.get
    assert caveats.verify_capability([link], resolver, context, root_issuer=signer.did) is None
    link["credentialSubject"]["caveats"][0]["params"]["limit"] = OTHER
    refused = caveats.verify_capability([link], resolver, context, root_issuer=signer.did)
    assert refused is not None


# ---------------------------------------------------------------------------
# Merkle proofs: the position
# ---------------------------------------------------------------------------


def _shape(index, size):
    """The sides of an RFC 6962 inclusion proof, worked out a second way."""
    sides, last = [], size - 1
    while last:
        if index % 2:
            sides.append(False)
        elif index < last:
            sides.append(True)
        index, last = index // 2, last // 2
    return sides


def test_a_merkle_proof_fits_only_its_own_position():
    for size in range(1, 18):
        leaves = [b"leaf%d" % i for i in range(size)]
        tree = merkle.MerkleTree(leaves=leaves)
        for i in range(size):
            proof = tree.proof(i)
            check = {"leaf": leaves[i], "root": tree.root()}
            assert [s.is_right for s in proof.steps] == _shape(i, size)
            assert merkle.verify_inclusion(proof=proof, **check)
            for claimed in range(size + 3):
                moved = merkle.InclusionProof(leaf_index=claimed, steps=proof.steps)
                exact = claimed < size and claimed == i
                got = merkle.verify_inclusion(proof=moved, tree_size=size, **check)
                assert got is exact, (size, i, claimed)
                if merkle.verify_inclusion(proof=moved, **check):
                    # With no size, only a position some tree gives these sides.
                    sides = [s.is_right for s in proof.steps]
                    assert any(_shape(claimed, n) == sides for n in range(claimed + 1, 70))
                for n in range(1, 24):
                    if merkle.verify_inclusion(proof=moved, tree_size=n, **check):
                        assert _shape(claimed, n) == [s.is_right for s in proof.steps]


def test_the_index_of_a_merkle_proof_is_checked():
    tree = merkle.MerkleTree(leaves=[b"a", b"b", b"c", b"d"])
    proof = tree.proof(0)
    for index in (1, 2, 3, 4, -1, True, "0", 0.0, None):
        moved = merkle.InclusionProof(leaf_index=index, steps=proof.steps)
        assert merkle.verify_inclusion(leaf=b"a", proof=moved, root=tree.root()) is False
    for size in (0, -1, 1, 2, 5, 8):
        assert (
            merkle.verify_inclusion(leaf=b"a", proof=proof, root=tree.root(), tree_size=size)
            is False
        ), size
    for size in (True, "4", 4.0):
        with pytest.raises(merkle.MerkleError):
            merkle.verify_inclusion(leaf=b"a", proof=proof, root=tree.root(), tree_size=size)
    # Leaf 1 of 2 and leaf 2 of 3 have the same sides: the size settles it.
    two = merkle.MerkleTree(leaves=[b"a", b"b"])
    moved = merkle.InclusionProof(leaf_index=2, steps=two.proof(1).steps)
    assert merkle.verify_inclusion(leaf=b"b", proof=moved, root=two.root(), tree_size=2) is False


def test_a_merkle_proof_from_json_is_read_strictly():
    tree = merkle.MerkleTree(leaves=[b"a", b"b", b"c"])
    given = tree.proof(1).to_dict()
    assert merkle.InclusionProof.from_dict(given) == tree.proof(1)
    step = given["steps"][0]
    bad = [
        dict(given, leaf_index="1"),
        dict(given, leaf_index=1.5),
        dict(given, leaf_index=True),
        dict(given, steps="x"),
        dict(given, steps=[dict(step, is_right="false")]),
        dict(given, steps=[dict(step, sibling=5)]),
        dict(given, steps=[dict(step, sibling=step["sibling"] + "=")]),
        dict(given, steps=[dict(step, sibling="u" + "*" + step["sibling"][1:])]),
        dict(given, steps=[dict(step, sibling=step["sibling"][:-4])]),
        dict(given, steps=[5]),
        {"steps": []},
        [],
    ]
    for value in bad:
        with pytest.raises(merkle.MerkleError):
            merkle.InclusionProof.from_dict(value)


# ---------------------------------------------------------------------------
# The right owner
# ---------------------------------------------------------------------------


def _records(signer):
    """One of each signed record by ``signer``: {name: (record, member naming its
    party, check(record, key) -> bool)}."""
    trail = at.AuditTrail()
    trail.append("charge", actor=signer.did, timestamp="2026-12-01T09:00:00Z")
    log = tl.TransparencyLog()
    log.append({"action": "x"})
    commitment, secret = oc.commit_outcome(signer, claim={"a": 1}, settlement=TERMS, valid_from=AT)
    attestation = oc.attest_outcome(
        signer, commitment=commitment, outcome={"result": "up"}, secret=secret
    )
    sth = tl.sign_tree_head(signer, log, log_id="log")
    return {
        "head": (
            at.signed_head(trail, signer),
            "signedBy",
            lambda r, k: at.verify_against_head(trail.entries, r, k)[0],
        ),
        "export": (
            at.signed_export(trail, signer),
            "exportedBy",
            lambda r, k: at.verify_export(r, k)[0],
        ),
        "oversight": (
            at.build_human_oversight_attestation(
                signer, reviewer="did:web:r.example", action_ref="x", decision="approved"
            ),
            "issuer",
            at.verify_human_oversight_attestation,
        ),
        "commitment": (commitment, "issuer", lambda r, k: oc.verify_commitment(r, k)[0]),
        "attestation": (attestation, "issuer", lambda r, k: oc.verify_attestation(r, k)[0]),
        "tree head": (sth, "issuer", lambda r, k: tl.verify_tree_head(r, k)[0]),
        "inclusion": (
            sth,
            "issuer",
            lambda r, k: tl.check_inclusion({"action": "x"}, 0, r, [], log_public_key=k) is None,
        ),
        "consistency": (
            sth,
            "issuer",
            lambda r, k: tl.check_consistency(r, r, [], log_public_key=k) is None,
        ),
    }


NAMES = [
    "head",
    "export",
    "oversight",
    "commitment",
    "attestation",
    "tree head",
    "inclusion",
    "consistency",
]


def test_every_record_is_in_the_list(owner):
    assert list(_records(owner[1])) == NAMES


@pytest.mark.parametrize("name", NAMES)
def test_a_record_counts_only_for_the_party_whose_key_signed_it(name, owner, other):
    keys, signer = owner
    record, member, check = _records(signer)[name]
    assert check(record, keys.public_key_jwk) is True
    assert check(record, other[0].public_key_jwk) is False
    # The signer writes another party's name, its own key in the proof.
    assert check(claiming(record, member, other[0].did, signer), keys.public_key_jwk) is False
    # The proof names the right DID, but was not made to assert anything.
    login = {k: v for k, v in record.items() if k != "proof"}
    login["proof"] = data_integrity.build_proof(
        login,
        signer._raw_priv,
        signer.verification_method_id(),
        proof_purpose="authentication",
    )
    assert check(login, keys.public_key_jwk) is False
    # A did:key names its one key: another key never signs for it.
    party = generate_identity()
    method = data_integrity.signer_verification_method(party.did)
    borrowed = claiming(record, member, party.did, signer, method)
    assert check(borrowed, keys.public_key_jwk) is False
    # No name, or one that is not text.
    for missing in (None, 5, "", ["x"]):
        assert check(claiming(record, member, missing, signer), keys.public_key_jwk) is False
    # A proof that names no key, or no proof.
    assert check({k: v for k, v in record.items() if k != "proof"}, keys.public_key_jwk) is False
    unnamed = copy.deepcopy(record)
    unnamed["proof"].pop("verificationMethod")
    assert check(unnamed, keys.public_key_jwk) is False


def test_the_reason_says_which_part_is_wrong(owner, other):
    keys, signer = owner
    records = _records(signer)
    key, wrong = keys.public_key_jwk, other[0].public_key_jwk
    for name, member, reasons, prefix in (
        ("export", "exportedBy", at.verify_export, ""),
        ("commitment", "issuer", lambda r, k: oc.verify_commitment_reasons(r, k)[1:], ""),
        ("attestation", "issuer", lambda r, k: oc.verify_attestation_reasons(r, k)[1:], ""),
        ("head", "signedBy", lambda r, k: at.verify_against_head([], r, k), "head_"),
    ):
        record = records[name][0]
        by = "issuer" if member == "issuer" else "signer"
        assert f"{prefix}proof_invalid" in reasons(record, wrong)[1], name
        claimed = claiming(record, member, "did:web:big.example", signer)
        assert f"{prefix}proof_not_by_{by}" in reasons(claimed, key)[1], name
    assert at.verify_export(records["head"][0], key) == (False, ["not_a_trail_export"])


@pytest.mark.parametrize("keeper", ["did:web", "did:key"])
def test_history_reads_a_head_only_for_the_party_it_names(tmp_path, owner, other, keeper):
    keys, signer = owner
    auditor_keys, auditor = other if keeper == "did:web" else identity()
    trail = at.AuditTrail(str(tmp_path / "t.jsonl"))
    trail.append("charge", actor=signer.did, timestamp="2026-12-01T09:00:00Z")
    good = at.signed_head(trail, auditor)
    forged = claiming(good, "signedBy", "did:web:bigaudit.example", auditor)
    # A did:key keeper is named, and the proof says so, but another key signed.
    party = generate_identity()
    method = data_integrity.signer_verification_method(party.did)
    borrowed = claiming(good, "signedBy", party.did, auditor, method)

    def statuses(head, key):
        records = history.build_history(
            signer.did,
            audit_trails=[str(tmp_path / "t.jsonl")],
            audit_heads=[head],
            audit_head_key=key,
        )
        return [(r.status, r.reason) for r in records]

    for key in (auditor_keys.public_key_jwk, auditor.get_public_key_multikey()):
        assert statuses(good, key) == [(history.VERIFIED, None)]
        assert statuses(forged, key) == [(history.FAILED, "signed_head_invalid")]
        assert statuses(borrowed, key) == [(history.FAILED, "signed_head_invalid")]
    assert statuses(good, keys.public_key_jwk)[0][0] != history.VERIFIED


# ---------------------------------------------------------------------------
# The right kind
# ---------------------------------------------------------------------------


def test_each_check_takes_only_its_own_kind_of_record(owner):
    keys, signer = owner
    records = _records(signer)
    call = signer.sign({"action": "pay", "target": "bank", "resource": "pay/bob"})
    kinds = {
        "head": "head",
        "export": "export",
        "oversight": "oversight",
        "commitment": "commitment",
        "attestation": "attestation",
        "tree head": "tree",
        "inclusion": "tree",
        "consistency": "tree",
    }
    for name, (_, _, check) in records.items():
        assert check(call, keys.public_key_jwk) is False, name
        for given, (record, _, _) in records.items():
            want = kinds[name] == kinds[given]
            assert check(record, keys.public_key_jwk) is want, (name, given)
    empty_head = at.signed_head(at.AuditTrail(), signer)
    assert at.verify_export(empty_head, keys.public_key_jwk)[0] is False
    empty_export = at.signed_export(at.AuditTrail(), signer)
    assert at.verify_export(empty_export, keys.public_key_jwk) == (True, [])


JUNK = [None, True, 5, 1.5, "x", b"x", [], [1], {}, {"type": 5}, {"type": [[]]}, {"proof": 5}]


@pytest.mark.parametrize("name", NAMES)
def test_no_check_fails_on_malformed_records(name, owner):
    keys, signer = owner
    record, _, check = _records(signer)[name]
    for junk in JUNK:
        assert check(junk, keys.public_key_jwk) is False
        for member in list(record) + ["type", "credentialSubject"]:
            if member == "@context":
                continue
            changed = dict(record)
            changed[member] = junk
            if changed != record:
                assert check(changed, keys.public_key_jwk) is False, (member, junk)
    for key in (None, "", 5, {}, "zNotAKey"):
        if name in ("inclusion", "consistency") and key is None:
            continue  # the call without a key: see the next tests
        assert check(record, key) is False


# ---------------------------------------------------------------------------
# A missing key
# ---------------------------------------------------------------------------


def test_a_tree_head_with_no_signature_is_never_accepted(owner):
    _, signer = owner
    log = tl.TransparencyLog()
    for i in range(5):
        log.append({"i": i})
        if i == 2:
            old = tl.sign_tree_head(signer, log, log_id="log")
    new = tl.sign_tree_head(signer, log, log_id="log")
    proof, steps = log.inclusion_proof(1), log.consistency_proof(3)
    # With no key only a did:key log is checked: any other says to pass it.
    unkeyed = None if signer.did.startswith("did:key:") else tl.REASON_LOG_KEY_REQUIRED
    assert tl.check_inclusion({"i": 1}, 1, new, proof) == unkeyed
    assert tl.check_consistency(old, new, steps) == unkeyed
    for bad in (
        {k: v for k, v in new.items() if k != "proof"},
        dict(new, proof={}),
        dict(new, proof=dict(new["proof"], type="Other")),
        dict(new, proof=dict(new["proof"], cryptosuite="other-2022")),
        dict(new, proof=dict(new["proof"], proofValue="z")),
        dict(new, issuer="did:web:big.example"),
        dict(new, issuer="did:key:z6MkNotAKey"),
        dict(new, type=["VerifiableCredential"]),
    ):
        assert tl.check_inclusion({"i": 1}, 1, bad, proof) == tl.REASON_INVALID_STH
        assert tl.check_consistency(old, bad, steps) == tl.REASON_INVALID_STH
        assert tl.check_consistency(bad, new, steps) == tl.REASON_INVALID_STH
    if signer.did.startswith("did:key:"):
        # The DID holds the key, so the proof is checked with it.
        edited = copy.deepcopy(new)
        edited["validFrom"] = "2020-01-01T00:00:00Z"
        assert tl.check_inclusion({"i": 1}, 1, edited, proof) == tl.REASON_INVALID_STH


def test_two_heads_are_consistent_only_when_they_are_of_one_log(owner, other):
    keys, signer = owner
    log = tl.TransparencyLog()
    for i in range(4):
        log.append({"i": i})
        if i == 1:
            prod = tl.sign_tree_head(signer, log, log_id="prod")
    steps = log.consistency_proof(2)
    same = tl.sign_tree_head(signer, log, log_id="prod")
    test = tl.sign_tree_head(signer, log, log_id="test")
    key = keys.public_key_jwk
    assert tl.check_consistency(prod, same, steps, log_public_key=key) is None
    unkeyed = None if signer.did.startswith("did:key:") else tl.REASON_LOG_KEY_REQUIRED
    assert tl.check_consistency(prod, same, steps) == unkeyed
    # One key signs heads for another log too: its head extends prod's
    # entries, and is still no later head of prod.
    assert tl.check_consistency(prod, test, steps, log_public_key=key) == tl.REASON_STH_MISMATCH
    assert tl.check_consistency(prod, test, steps) == tl.REASON_STH_MISMATCH
    # A head that names another issuer, signed with the same key.
    moved = Signer(private_key=keys.private_key_jwk, did="did:web:test-log.example.com")
    elsewhere = tl.sign_tree_head(moved, log, log_id="prod")
    assert (
        tl.check_consistency(prod, elsewhere, steps, log_public_key=key) == tl.REASON_STH_MISMATCH
    )
    assert tl.check_consistency(prod, elsewhere, steps) == tl.REASON_STH_MISMATCH
    # Two heads by two parties.
    theirs = tl.sign_tree_head(other[1], log, log_id="prod")
    assert tl.check_consistency(prod, theirs, steps) == tl.REASON_STH_MISMATCH


def test_a_key_checks_only_the_records_of_its_own_party(owner, other):
    """The caller checks each record with the key of the party it names. A
    did:key party holds its key, so no other key signs for it."""
    keys, signer = owner
    party_keys = other[0]
    forged = Signer(private_key=keys.private_key_jwk, did=party_keys.did)
    commitment, _ = oc.commit_outcome(forged, claim={"a": 1}, settlement=TERMS, valid_from=AT)
    assert commitment["issuer"] == party_keys.did
    assert oc.verify_commitment(commitment, party_keys.public_key_jwk)[0] is False
    head = tl.sign_tree_head(forged, tl.TransparencyLog([b"x" * 32]), log_id="log")
    assert tl.verify_tree_head(head, party_keys.public_key_jwk)[0] is False
    # A did:key party holds its key: the test above shows no other key signs
    # for it.


def test_a_commitment_with_no_signature_is_never_accepted(owner):
    keys, signer = owner
    commitment, secret = oc.commit_outcome(signer, claim={"a": 1}, settlement=TERMS, valid_from=AT)
    attestation = oc.attest_outcome(
        signer, commitment=commitment, outcome={"result": "up"}, secret=secret
    )

    def reasons(given, **more):
        return oc.verify_attestation_reasons(
            attestation, keys.public_key_jwk, commitment=given, **more
        )[2]

    unkeyed = [] if signer.did.startswith("did:key:") else [oc.REASON_COMMITTER_KEY_REQUIRED]
    assert reasons(commitment) == unkeyed
    assert reasons(commitment, committer_public_key=keys.public_key_jwk) == []
    unsigned = {k: v for k, v in commitment.items() if k != "proof"}
    for bad in (unsigned, dict(commitment, proof={}), dict(commitment, type=["X"])):
        assert reasons(bad) and reasons(bad)[0].startswith("commitment_invalid:")
    if signer.did.startswith("did:key:"):
        edited = copy.deepcopy(commitment)
        edited["credentialSubject"]["settlement"]["method"] = "coin toss"
        assert reasons(edited) == ["commitment_invalid:proof_invalid"]


def test_with_no_key_a_proof_made_for_another_context_is_refused(owner):
    keys, signer = owner
    log = tl.TransparencyLog()
    for i in range(4):
        log.append({"i": i})
        if i == 1:
            old = tl.sign_tree_head(signer, log, log_id="log")
    new = tl.sign_tree_head(signer, log, log_id="log")
    proof, steps = log.inclusion_proof(1), log.consistency_proof(2)
    did_key = signer.did.startswith("did:key:")
    unkeyed = None if did_key else tl.REASON_LOG_KEY_REQUIRED
    assert tl.check_inclusion({"i": 1}, 1, new, proof) == unkeyed
    assert tl.check_consistency(old, new, steps) == unkeyed
    moved = copy.deepcopy(new)
    moved["proof"]["@context"] = ["https://example.org/other"]
    assert tl.check_inclusion({"i": 1}, 1, moved, proof) == tl.REASON_INVALID_STH
    assert tl.check_consistency(old, moved, steps) == tl.REASON_INVALID_STH

    commitment, secret = oc.commit_outcome(signer, claim={"a": 1}, settlement=TERMS, valid_from=AT)
    attestation = oc.attest_outcome(
        signer, commitment=commitment, outcome={"result": "up"}, secret=secret
    )
    assert oc.verify_attestation_reasons(attestation, keys.public_key_jwk, commitment=commitment)[
        2
    ] == ([] if did_key else [oc.REASON_COMMITTER_KEY_REQUIRED])
    other = copy.deepcopy(commitment)
    other["proof"]["@context"] = ["https://example.org/other"]
    refused = oc.verify_attestation_reasons(attestation, keys.public_key_jwk, commitment=other)[2]
    assert refused and refused[0].startswith("commitment_invalid:")


# ---------------------------------------------------------------------------
# Log receipts in a history
# ---------------------------------------------------------------------------


def test_one_bad_receipt_never_hides_the_timeline(tmp_path):
    keys, signer = identity()
    log_keys, log_signer = identity("log.example.com")
    intent = {"action": "pay", "target": "bank", "resource": "pay/bob"}
    entries = [signer.sign(intent) for _ in range(3)]
    log = tl.TransparencyLog()
    for entry in entries:
        log.append(entry)
    sth = tl.sign_tree_head(log_signer, log, log_id="log")
    good = {"entry": entries[0], "index": 0, "proof": log.inclusion_proof(0), "sth": sth}
    step = good["proof"][0]
    short = "u" + "AAAA"
    bad = [
        dict(good, proof=[short, short]),
        dict(good, proof=["u***", step]),
        dict(good, proof=["u" + "\n" + step[1:], good["proof"][1]]),
        dict(good, proof=[step + "=", good["proof"][1]]),
        dict(good, proof=[step[:-1], good["proof"][1]]),
        dict(good, proof=[5, None]),
        dict(good, proof=["\ud800", step]),
        dict(good, index=2**70),
        dict(good, index=-1),
        dict(good, sth=dict(sth, credentialSubject="x")),
        dict(good, sth=dict(sth, credentialSubject=dict(sth["credentialSubject"], rootHash=5))),
        dict(good, sth=dict(sth, credentialSubject=dict(sth["credentialSubject"], treeSize=True))),
        dict(good, sth=dict(sth, type=7)),
        dict(good, sth=[]),
        dict(good, entry=dict(entries[0], validFrom=[5])),
        dict(good, entry=dict(entries[0], big=BIG)),
        dict(good, entry=dict(entries[0], proof=[1, 2])),
    ]
    path = tmp_path / "receipts.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in [good] + bad), encoding="utf-8")
    for key in (log_keys.public_key_jwk, None):
        records = history.build_history(keys.did, transparency=[str(path)], log_public_key=key)
        assert len(records) == 1 + len(bad)
        refs = {r.ref: r for r in records}
        first = refs[f"{path}:1"]
        assert first.status == (history.VERIFIED if key else history.UNVERIFIABLE)
        others = [r for r in records if r is not first]
        assert {r.status for r in others} == {history.FAILED}
        assert refs[f"{path}:2"].reason == tl.REASON_INCLUSION_FAILED


def test_a_malformed_grant_or_journal_line_never_hides_the_timeline(tmp_path):
    keys, signer = identity()
    grant = signer.sign(
        {"action": "pay", "target": "bank", "resource": "pay/bob", "delegatee": "did:web:x.example"}
    )
    grants = tmp_path / "grants.json"
    odd = [dict(grant, id=junk) for junk in ([1], {"a": 1}, None, 5)]
    grants.write_text(json.dumps([grant, *odd]), encoding="utf-8")
    beats = [{"heartbeats": junk} for junk in (True, 5, {"a": 1}, [5], "x")]
    entry = {"did": keys.did, "op": "head"}
    lines = [
        dict(entry, entry={"session": "s", "opening": junk}) for junk in ([1], {"a": 1}, 5, None)
    ]
    lines += [dict(entry, op="freeze", entry={"keys": {"z": proof}}) for proof in beats]
    journal = tmp_path / "lineage.jsonl"
    journal.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
    records = history.build_history(keys.did, grants=[str(grants)], vitals_dirs=[str(tmp_path)])
    assert sum(r.source == "grant" for r in records) == 1 + len(odd)
    assert sum(r.source == "lineage" for r in records) == len(lines)
    assert "source_unreadable" not in {r.reason for r in records}
    assert records[0].status == history.VERIFIED


def test_log_hashes_are_read_strictly(owner):
    keys, signer = owner
    log = tl.TransparencyLog()
    for i in range(4):
        log.append({"i": i})
    sth = tl.sign_tree_head(signer, log, log_id="log")
    proof = log.inclusion_proof(1)
    raw = tl._unmb(proof[0])
    assert tl._mb(raw) == proof[0]
    last = proof[0][-1]
    loose = proof[0][:-1] + chr(ord(last) + 1)  # other spare bits, the same bytes
    for text in (
        loose,
        proof[0] + "=",
        proof[0] + "\n",
        "u" + "!" + proof[0][1:],
        "z" + proof[0][1:],
    ):
        with pytest.raises(tl.TransparencyError):
            tl._unmb(text)
        got = tl.check_inclusion({"i": 1}, 1, sth, [text] + proof[1:])
        assert got == tl.REASON_INCLUSION_FAILED


# ---------------------------------------------------------------------------
# Writing a trail
# ---------------------------------------------------------------------------

BAD_ENTRIES = [
    {"action": 5},
    {"action": None},
    {"action": b"x"},
    {"action": "a", "actor": 5},
    {"action": "a", "resource": ["x"]},
    {"action": "a", "decision": True},
    {"action": "a", "metadata": [1]},
    {"action": "a", "metadata": "x"},
    {"action": "a", "timestamp": 5},
    {"action": "a", "timestamp": 0},
    {"action": "a", "metadata": {"x": {1, 2}}},
    {"action": "a", "metadata": {1: "x"}},
    {"action": "a", "metadata": {"x": float("nan")}},
    {"action": "a", "metadata": {"x": "\ud800"}},
    {"action": "\ud800"},
]


@pytest.mark.parametrize("entry", BAD_ENTRIES, ids=repr)
def test_an_entry_no_reader_accepts_is_never_written(tmp_path, entry):
    path = tmp_path / "t.jsonl"
    trail = at.AuditTrail(str(path))
    trail.append("first")
    before = path.read_bytes()
    for target in (trail, at.AuditTrail()):
        size = len(target)
        with pytest.raises((ValueError, TypeError)):
            target.append(**entry)
        assert len(target) == size
    assert path.read_bytes() == before
    trail.append("second")
    assert len(at.AuditTrail(str(path))) == 2


def test_a_trail_keeps_its_own_copy_of_the_metadata(tmp_path, owner):
    keys, signer = owner
    for trail in (at.AuditTrail(), at.AuditTrail(str(tmp_path / "t.jsonl"))):
        given = {"list": [1], "deep": {"x": 1}}
        trail.append("a", metadata=given)
        given["list"].append(2)
        given["deep"]["x"] = 99
        given["new"] = True
        assert trail.verify() == (True, None)
        assert trail.entries[0].metadata == {"list": [1], "deep": {"x": 1}}
        assert at.verify_export(at.signed_export(trail, signer), keys.public_key_jwk)[0]


def _nested(levels):
    value = inner = {}
    for _ in range(levels - 1):
        inner["d"] = {}
        inner = inner["d"]
    return value


def test_an_entry_nests_no_deeper_than_every_reader_takes(tmp_path, owner):
    from vouch import _corecall

    keys, signer = owner
    path = tmp_path / "t.jsonl"
    trail = at.AuditTrail(str(path))
    # The strict reader takes 127 levels. The export puts an entry two levels
    # down, and metadata one more.
    trail.append("deep", metadata=_nested(124))
    export = at.signed_export(trail, signer)
    _corecall._core.check_json_no_duplicates(json.dumps(export))  # the strict reader
    assert at.verify_export(export, keys.public_key_jwk)[0]
    before = path.read_bytes()
    for levels in (125, 128, 400, 5000):
        with pytest.raises(ValueError, match="nested too deeply"):
            trail.append("deeper", metadata=_nested(levels))
    loop = {}
    loop["self"] = loop
    with pytest.raises(ValueError, match="nested too deeply"):
        trail.append("loop", metadata=loop)
    assert path.read_bytes() == before


# ---------------------------------------------------------------------------
# Trails on Windows, with the Windows calls played by Linux ones
# ---------------------------------------------------------------------------

FAKE_MSVCRT = textwrap.dedent(
    """
    import errno, fcntl, os, types

    def make(log=None):
        def locking(fd, mode, count):
            start = os.lseek(fd, 0, os.SEEK_CUR)
            if log is not None:
                log.append((mode, start, count))
            kind = fcntl.LOCK_UN if mode == 0 else fcntl.LOCK_EX | fcntl.LOCK_NB
            try:
                fcntl.flock(fd, kind)
            except OSError:
                raise OSError(errno.EACCES, "Permission denied") from None
        return types.SimpleNamespace(LK_UNLCK=0, LK_LOCK=1, LK_NBLCK=2, locking=locking)
    """
)


def _fake_msvcrt(log=None):
    space = {}
    exec(FAKE_MSVCRT, space)  # noqa: S102 - the text above
    return space["make"](log)


@plays_windows_lock
def test_windows_opens_a_trail_as_bytes_and_locks_it(tmp_path, monkeypatch):
    calls, flags = [], []
    real_open, binary = os.open, 1 << 40
    monkeypatch.setattr(at, "_fcntl", None)
    monkeypatch.setattr(at, "_msvcrt", _fake_msvcrt(calls))
    monkeypatch.setattr(at, "_O_BINARY", binary)

    def spy(path, flag, *rest, **more):
        flags.append(flag)
        return real_open(path, flag & ~binary, *rest, **more)

    monkeypatch.setattr(at.os, "open", spy)
    path = str(tmp_path / "t.jsonl")
    trail = at.AuditTrail(path)
    trail.append("a")
    trail.append("b")
    assert len(at.AuditTrail(path)) == 2
    assert at.truncate_torn_tail(path) == 0
    assert at.load_trail(path).verify() == (True, None)
    assert len(flags) >= 4 and all(f & binary for f in flags)
    # Every lock is let go, on the same byte, past any entry.
    assert [mode for mode, _, _ in calls] == [2, 0] * (len(calls) // 2) and len(calls) >= 8
    assert {(start, count) for _, start, count in calls} == {(at._LOCK_OFFSET, 1)}
    assert os.path.getsize(path) < at._LOCK_OFFSET < 2**31
    assert Path(path).read_bytes().count(b"\n") == 2


def test_windows_waits_for_the_lock_and_gives_up_after_a_while(tmp_path, monkeypatch):
    tries = []

    def held(fd, mode, count):
        tries.append(mode)
        if len(tries) < 4 or held.forever:
            raise OSError(errno.EACCES, "Permission denied")

    held.forever = False
    fake = types.SimpleNamespace(LK_UNLCK=0, LK_LOCK=1, LK_NBLCK=2, locking=held)
    monkeypatch.setattr(at, "_fcntl", None)
    monkeypatch.setattr(at, "_msvcrt", fake)
    monkeypatch.setattr(at, "_LOCK_PAUSE", 0.0)
    trail = at.AuditTrail(str(tmp_path / "t.jsonl"))
    trail.append("a")
    assert tries == [2, 2, 2, 2, 0]
    held.forever = True
    monkeypatch.setattr(at, "_LOCK_WAIT", 0.0)
    with pytest.raises(TimeoutError, match="locked"):
        trail.append("b")
    assert len(trail) == 1

    def broken(fd, mode, count):
        raise OSError(errno.EBADF, "Bad file descriptor")

    monkeypatch.setattr(
        at, "_msvcrt", types.SimpleNamespace(LK_UNLCK=0, LK_NBLCK=2, locking=broken)
    )
    with pytest.raises(OSError) as error:
        trail.append("c")
    assert error.value.errno == errno.EBADF


HOLDER = textwrap.dedent(
    """
    import fcntl, os, sys, time
    fd = os.open(sys.argv[1], os.O_RDONLY)
    fcntl.flock(fd, fcntl.LOCK_EX)
    print("held", flush=True)
    time.sleep(60)
    """
)


@pytest.mark.skipif(at._fcntl is None, reason="POSIX file locks")
def test_a_trail_locked_by_another_program_stops_the_wait(tmp_path, monkeypatch):
    path = str(tmp_path / "t.jsonl")
    trail = at.AuditTrail(path)
    trail.append("a")
    # Read access is enough to hold the lock, so a reader never waits for ever.
    holder = subprocess.Popen(
        [sys.executable, "-c", HOLDER, path], stdout=subprocess.PIPE, text=True
    )
    try:
        assert holder.stdout.readline().strip() == "held"
        monkeypatch.setattr(at, "_LOCK_WAIT", 0.3)
        for blocked in (
            lambda: at.load_trail(path),
            lambda: at.AuditTrail(path),
            lambda: trail.append("b"),
        ):
            with pytest.raises(TimeoutError, match="locked"):
                blocked()
    finally:
        holder.kill()
        holder.wait(timeout=30)
    trail.append("b")
    assert len(at.load_trail(path)) == 2


WRITER = FAKE_MSVCRT + textwrap.dedent(
    """
    import sys
    from vouch.accountability import audit_trail as at

    at._fcntl, at._msvcrt = None, make()
    trail = at.AuditTrail(sys.argv[1])
    for i in range(60):
        trail.append(sys.argv[2], metadata={"i": i})
        if i % 7 == 0:
            at.AuditTrail(sys.argv[1])  # a reader sees only whole lines
            at.load_trail(sys.argv[1])
    """
)


@plays_windows_lock
def test_two_programs_write_one_chain_with_the_windows_lock(tmp_path):
    path = str(tmp_path / "t.jsonl")
    path_list = os.pathsep.join([str(ROOT), os.environ.get("PYTHONPATH", "")])
    writers = [
        subprocess.Popen(
            [sys.executable, "-c", WRITER, path, name], env=dict(os.environ, PYTHONPATH=path_list)
        )
        for name in ("one", "two")
    ]
    assert [w.wait(timeout=240) for w in writers] == [0, 0]
    trail = at.AuditTrail(path)
    assert len(trail) == 120 and trail.verify() == (True, None)
    assert {e.action for e in trail.entries} == {"one", "two"}


# ---------------------------------------------------------------------------
# The flight recorder
# ---------------------------------------------------------------------------


def _lines(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines()]


def test_a_failed_write_loses_nothing(tmp_path, caplog):
    folder = tmp_path / "logs"
    recorder = FlightRecorder(log_path=str(folder / "r.log"), buffer_size=2)
    folder.rmdir()
    recorder.allowed("did:web:a.example", "read", {"n": 1})
    recorder.allowed("did:web:a.example", "read", {"n": 2})
    recorder.blocked("did:web:a.example", "rm", "not allowed")
    assert "flush failed" in caplog.text
    folder.mkdir()
    recorder.allowed("did:web:a.example", "read", {"n": 3})
    recorder.flush()
    assert [r.get("args", {}).get("n") for r in _lines(folder / "r.log")] == [1, 2, None, 3]
    assert recorder.get_stats() == {"allowed": 3, "blocked": 1, "errors": 0, "total": 4}


def test_a_log_that_cannot_be_written_keeps_only_the_newest_entries(tmp_path, caplog, monkeypatch):
    from vouch.accountability import flight_recorder

    monkeypatch.setattr(flight_recorder, "MAX_KEPT_ENTRIES", 5)
    folder = tmp_path / "logs"
    recorder = FlightRecorder(log_path=str(folder / "r.log"))
    folder.rmdir()
    for n in range(12):
        recorder.allowed("did:web:a.example", "read", {"n": n})
        assert len(recorder._buffer) <= 5
    assert "keeps only the newest 5 entries" in caplog.text
    folder.mkdir()
    recorder.allowed("did:web:a.example", "read", {"n": 12})
    assert [r["args"]["n"] for r in _lines(folder / "r.log")] == [8, 9, 10, 11, 12]
    assert "dropped 8 entries it could not write" in caplog.text
    assert recorder._buffer == [] and recorder._dropped == 0


def test_a_buffer_larger_than_the_cap_drops_nothing_on_a_working_disk(
    tmp_path, caplog, monkeypatch
):
    from vouch.accountability import flight_recorder

    monkeypatch.setattr(flight_recorder, "MAX_KEPT_ENTRIES", 5)
    path = tmp_path / "r.log"
    recorder = FlightRecorder(log_path=str(path), buffer_size=9)
    for n in range(8):
        recorder.allowed("did:web:a.example", "read", {"n": n})
        assert len(recorder._buffer) <= 5
    recorder.flush()
    assert [r["args"]["n"] for r in _lines(path)] == list(range(8))
    assert "keeps only the newest" not in caplog.text
    assert "dropped" not in caplog.text


def test_a_value_with_no_json_form_never_holds_up_the_log(tmp_path):
    path = tmp_path / "r.log"
    recorder = FlightRecorder(log_path=str(path))
    recorder.allowed("did:web:a.example", "read", {"when": AT, "raw": b"x", 1: {2}})
    loop = {}
    loop["self"] = loop
    recorder.allowed("did:web:a.example", "read", loop)
    recorder.allowed("did:web:a.example", "read", {(1, 2): 3})

    class Broken:
        def __str__(self):
            raise RuntimeError("no text")

    recorder.allowed("did:web:a.example", "read", {"x": Broken()})
    recorder.allowed("did:web:a.example", "read", {"x": float("nan"), "y": [float("-inf"), 1.5]})
    recorder.allowed("did:web:a.example", "read", {1: 2, "n": [10**5000, 7]})
    given = {"n": 2}
    batched = FlightRecorder(log_path=str(path), buffer_size=9)
    batched.allowed("did:web:a.example", "read", given)
    given["n"] = 3  # the entry says what the call had
    batched.flush()
    assert [r["event"] for r in _lines(path)] == ["ALLOWED"] * 7
    assert [r["tool"] for r in _lines(path)] == ["read"] * 7
    assert _lines(path)[0]["args"]["when"].startswith("2026-12-01")
    # Only the values with no JSON form become text; every line is strict JSON.
    assert _lines(path)[1]["args"] == {"self": "(no JSON form)"}
    assert _lines(path)[2]["args"] == {"(1, 2)": 3}
    assert _lines(path)[3]["args"] == {"x": "(no JSON form)"}
    assert _lines(path)[4]["args"] == {"x": "nan", "y": ["-inf", 1.5]}
    assert _lines(path)[5]["args"] == {"1": 2, "n": ["(no JSON form)", 7]}
    assert _lines(path)[6]["args"] == {"n": 2}

    def strict(text):
        raise ValueError(text)

    for line in path.read_text().splitlines():
        json.loads(line, parse_constant=strict)


def test_a_line_with_no_json_form_at_all_keeps_the_time_and_event(tmp_path, monkeypatch):
    from vouch.accountability import flight_recorder as fr

    def broken(*args):
        raise RecursionError("no form")

    monkeypatch.setattr(fr, "_as_text_where_needed", broken)
    path = tmp_path / "r.log"
    FlightRecorder(log_path=str(path)).allowed("did:web:a.example", "pay", {"n": float("nan")})
    (line,) = _lines(path)
    assert set(line) == {"timestamp", "event"} and line["event"] == "ALLOWED"


def test_a_line_cut_short_by_a_full_disk_stays_alone(tmp_path):
    path = tmp_path / "r.log"
    path.write_bytes(b'{"timestamp": "2026-12-01T09:00:00Z", "eve')
    recorder = FlightRecorder(log_path=str(path))
    recorder.allowed("did:web:a.example", "read")
    assert [e.event for e in recorder.read_recent()] == ["ALLOWED"]


def test_each_entry_is_on_disk_when_the_call_returns(tmp_path):
    path = tmp_path / "r.log"
    recorder = FlightRecorder(log_path=str(path))
    recorder.allowed("did:web:a.example", "read")
    assert len(_lines(path)) == 1
    batched = FlightRecorder(log_path=str(tmp_path / "b.log"), buffer_size=3)
    batched.allowed("did:web:a.example", "read")
    assert not (tmp_path / "b.log").exists()
    batched.shutdown()
    assert [r["event"] for r in _lines(tmp_path / "b.log")] == ["ALLOWED", "SESSION_END"]


@pytest.mark.parametrize(
    "name", ["agent.log.d/recorder.log", "agent.log.d/recorder", "x.log/a.jsonl"]
)
def test_rotation_renames_only_the_file(tmp_path, name):
    path = tmp_path / name
    recorder = FlightRecorder(log_path=str(path), max_file_size=1)
    for n in range(4):
        recorder.log(EventType.ALLOWED, did="did:web:a.example", args={"n": n})
    assert sorted(p.name for p in tmp_path.iterdir()) == [name.split("/")[0]]
    kept = [p for p in path.parent.iterdir()]
    assert len(kept) == 4 and not path.exists()  # four rotations, none over another
    found = sorted(r["args"]["n"] for p in kept for r in _lines(p))
    assert found == [0, 1, 2, 3]
    assert all(p.name.startswith(path.stem + ".") for p in kept)
    assert all(p.suffix == path.suffix for p in kept) or not path.suffix


# ---------------------------------------------------------------------------
# Times in a history, and tree sizes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "given,want",
    [
        ("2026-06-14T10:00:00Z", "2026-06-14T10:00:00Z"),
        ("2026-06-14T10:00:00.123456Z", "2026-06-14T10:00:00Z"),
        ("2026-06-14T10:00:00+02:00", "2026-06-14T08:00:00Z"),
        ("2026-06-14T10:00:00", "2026-06-14T10:00:00Z"),
        ("2026-06-14 10:00:00", "2026-06-14T10:00:00Z"),
        ("2026-06-14 10:00:00.5", "2026-06-14T10:00:00Z"),
        ("2026-06-14", "2026-06-14T00:00:00Z"),
        (1781431200, "2026-06-14T10:00:00Z"),
        ("2026-W24-1", None),
        ("20260614T100000Z", None),
        ("2026-06-14T10", None),
        ("2026-06-14T10:00:00Z ", None),
        ("2026-06-14t10:00:00z", None),
        ("2026-06-14T24:00:00Z", None),
        ("2026-02-30", None),
        ("\u0662026-06-14", None),
        ("", None),
        (True, None),
        ([5], None),
        (float("inf"), None),
        (10**400, None),
    ],
)
def test_history_reads_the_same_times_on_every_python(given, want):
    assert history._time(given) == want


def test_an_empty_tree_has_one_root():
    empty, root = hashlib.sha256(b"").digest(), tl.merkle_tree_hash([b"a"])
    assert tl.verify_consistency(0, 1, [], empty, root) is True
    assert tl.verify_consistency(0, 0, [], empty, empty) is True
    assert tl.verify_consistency(0, 1, [], b"\x01" * 32, root) is False
    assert tl.verify_consistency(0, 0, [], root, root) is False
    assert tl.verify_consistency(0, 1, [root], empty, root) is False


def test_tree_sizes_are_whole_numbers(owner):
    keys, signer = owner
    leaf = b"a"
    root = tl.merkle_tree_hash([leaf])
    for size in (True, 1.0, "1", None):
        assert tl.verify_inclusion(leaf, 0, size, [], root) is False
        assert tl.verify_consistency(size, 1, [], root, root) is False
        assert tl.verify_consistency(1, size, [], root, root) is False
    for index in (False, 0.0, "0", None):
        assert tl.verify_inclusion(leaf, index, 1, [], root) is False
    two = tl.merkle_tree_hash([b"\0" * 32, b"b"])
    for step in (32, "x", b"short", None):
        assert tl.verify_inclusion(leaf, 0, 2, [step], two) is False
        assert tl.verify_consistency(1, 2, [step], root, two) is False
    for bad_root in (None, 32, "x", b"short"):
        assert tl.verify_inclusion(leaf, 0, 1, [], bad_root) is False
        assert tl.verify_consistency(1, 1, [], bad_root, bad_root) is False
    log = tl.TransparencyLog()
    log.append({"i": 0})
    sth = tl.sign_tree_head(signer, log, log_id="log")
    for size in (True, 1.0, -1, "1"):
        subject = dict(sth["credentialSubject"], treeSize=size)
        changed = claiming(dict(sth, credentialSubject=subject), "issuer", signer.did, signer)
        assert tl.verify_tree_head(changed, keys.public_key_jwk) == (False, None)
        got = tl.check_inclusion({"i": 0}, 0, changed, [], log_public_key=keys.public_key_jwk)
        assert got == tl.REASON_INVALID_STH


# ---------------------------------------------------------------------------
# Records made by the published 4.4.1 package
# ---------------------------------------------------------------------------


@pytest.fixture(params=["didWeb", "didKey"])
def made(request):
    return MADE["sets"][request.param]


def test_a_trail_of_4_4_1_still_opens(tmp_path, made):
    path = tmp_path / "t.jsonl"
    path.write_bytes(made["trail"].encode("utf-8"))
    key = made["publicKeyJwk"]
    for head in (made["head"], made["olderHead"]):
        trail = at.AuditTrail(str(path), head=head, head_public_key=key)
        assert at.verify_against_head(trail.entries, head, key) == (True, [])
        assert at.load_trail(str(path), head=head, head_public_key=key).verify() == (True, None)
    assert at.verify_export(made["export"], key) == (True, [])
    assert at.verify_export(made["emptyExport"], key) == (True, [])
    trail.append("later")
    assert len(at.AuditTrail(str(path), head=made["head"], head_public_key=key)) == 4
    auditor = "did:web:nobody.example"
    records = history.build_history(
        made["did"], audit_trails=[str(path)], audit_heads=[made["head"]], audit_head_key=key
    )
    assert len(records) == 3 and auditor not in str(records)


def test_signed_records_of_4_4_1_still_verify(made):
    key = made["publicKeyJwk"]
    assert at.verify_human_oversight_attestation(made["oversight"], key) is True
    assert oc.verify_commitment(made["commitment"], key)[0]
    assert oc.verify_commitment(made["privateCommitment"], key)[0]
    # With no key only a did:key party is checked: any other says to pass it.
    did_key = made["did"].startswith("did:key:")
    for name, commitment in (
        ("attestation", "commitment"),
        ("privateAttestation", "privateCommitment"),
    ):
        for more in ({}, {"committer_public_key": key}):
            ok, _, reasons = oc.verify_attestation_reasons(
                made[name], key, commitment=made[commitment], **more
            )
            if more or did_key:
                assert ok and reasons == []
            else:
                assert not ok and reasons == [oc.REASON_COMMITTER_KEY_REQUIRED]
    for more in ({}, {"log_public_key": key}):
        expected = None if more or did_key else tl.REASON_LOG_KEY_REQUIRED
        old, new = made["oldTreeHead"], made["newTreeHead"]
        assert tl.check_consistency(old, new, made["consistency"], **more) == expected
        for receipt in made["receipts"]:
            got = tl.check_inclusion(
                receipt["entry"], receipt["index"], receipt["sth"], receipt["proof"], **more
            )
            assert got == expected
    from vouch.verifier import _coerce_ed25519_public_key

    assert data_integrity.verify_proof(made["document"], _coerce_ed25519_public_key(key)) is True
    # A 4.4.1 reasoned action carries the Ed25519 proof alone: refused by
    # default, taken with the opt-out.
    action = made["reasonedAction"]
    refused = reasoning.check_reasoned_action(action, key, require_post_quantum=True)
    assert refused == "invalid_proof"
    assert reasoning.check_reasoned_action(action, key, require_post_quantum=False) is None
    got = caveats.verify_capability(
        made["capability"],
        made["capabilityKeys"].get,
        {"action": "refund", "amount": 5},
        root_issuer=made["did"],
        now=AT,
    )
    assert got is None


def test_merkle_proofs_of_4_4_1_still_verify():
    assert len(MADE["merkleTrees"]) == 9
    for tree in MADE["merkleTrees"]:
        root = merkle._decode_multibase(tree["root"])
        for i, given in enumerate(tree["proofs"]):
            proof = merkle.InclusionProof.from_dict(given)
            leaf = b"leaf%d" % i
            assert merkle.verify_inclusion(leaf=leaf, proof=proof, root=root)
            assert merkle.verify_inclusion(
                leaf=leaf, proof=proof, root=root, tree_size=tree["size"]
            )


# ---------------------------------------------------------------------------
# The arguments a call signs read their numbers exactly
# ---------------------------------------------------------------------------


def test_a_call_with_an_amount_past_64_bits_is_refused_when_signed_and_checked():
    from vouch.guard import call_resource
    from vouch.guard._resource import resource_problem
    from vouch.profiles.governor import grants as governor

    message = "the whole number 100000000000000000001 is outside the 64-bit range"
    for amount in (10**20 + 1, 10**20 + 7):
        arguments = {"amount": amount, "to": "bob"}
        with pytest.raises(ValueError, match=f"the whole number {amount} is outside"):
            call_resource(arguments)
        with pytest.raises(ValueError, match="is outside the 64-bit range"):
            governor.call_resource(arguments)
        # The template's refusal names the field, never the amount: it may
        # go into the guard's log.
        with pytest.raises(ValueError) as template:
            call_resource(arguments, "pay/{amount}")
        assert str(template.value) == (
            "{amount} holds a whole number outside the 64-bit range, which has no exact JSON "
            "reading: write it as text"
        )
        assert str(amount) not in str(template.value)
    with pytest.raises(ValueError) as refused:
        call_resource({"amount": 10**20 + 1})
    assert str(refused.value).startswith(message)
    assert resource_problem(refused.value) == (
        "WholeNumber: an argument holds a whole number outside the 64-bit range, which has no "
        "exact JSON reading: write it as text"
    )
    # Inside the range every amount is its own resource, and text is exact.
    assert call_resource({"amount": 2**64 - 1}) != call_resource({"amount": 2**64 - 2})
    assert call_resource({"amount": "100000000000000000001"}) != call_resource(
        {"amount": "100000000000000000007"}
    )
    assert governor.call_resource({"amount": 2**63}) != governor.call_resource(
        {"amount": 2**63 + 1}
    )
    assert call_resource({"amount": 2**64 - 1}, "pay/{amount}") == "pay/18446744073709551615"


@pytest.mark.parametrize("amount", [1e20, -9.99e20, 2.0**64, 1.2345678901234567e19])
def test_a_call_with_a_float_whose_json_is_another_whole_number_is_refused(amount):
    """A float such as 1e20 in a tool call is refused, as the TypeScript
    guard refuses it, when the call is signed and when the guard checks it."""
    from vouch.guard import call_resource
    from vouch.integrations.adk import _canonical_args
    from vouch.integrations.langchain.mcp import SignEachCall
    from vouch.profiles.governor import grants as governor
    from vouch.servers.connect import CallSigner

    from vouch._mcp_sign import CallSigning

    each_call = object.__new__(SignEachCall)
    each_call._resource, each_call._use_published = None, False
    each_call._signing = CallSigning()
    makers = (
        call_resource,
        governor.call_resource,
        _canonical_args,
        lambda args: CallSigner("did:web:tools.example.com").intent("pay", args),
        lambda args: each_call._resource_for("pay", args, None),
    )
    for make in makers:
        with pytest.raises(ValueError, match="whole number|written in JSON as"):
            make({"amount": amount, "to": "bob"})
        # From 1e21 up RFC 8785 keeps the exponent, and a fraction is a fraction.
        for fine in (1e21, 1e25, 1.5, 2.0**53):
            assert make({"amount": fine, "to": "bob"})


def test_a_guarded_function_refuses_an_amount_past_64_bits():
    from vouch.guard import Call, Guard, call_resource
    from vouch.guard._resource import resource_problem
    from vouch.replay import MemoryReplayStore

    keys, signer = identity()
    guard = Guard(
        policy={
            "version": 1,
            "target": "bank",
            "trust": {"issuers": [keys.did]},
            "rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}],
            "checks": {"revocation": False},
        },
        replay_store=MemoryReplayStore(),
    )
    # A credential for the exact text of the amount, as a signer that skips
    # the number check would make it.
    resource = '{"amount":100000000000000000001,"to":"bob"}'
    credential = signer.sign({"action": "pay", "target": "bank", "resource": resource})
    try:
        call_resource({"amount": 10**20 + 7, "to": "bob"})
    except ValueError as exc:
        error = resource_problem(exc)
    decision = guard.check(credential, Call("pay", "", resource_error=error))
    assert not decision.allowed
    assert decision.detail == (
        "arguments cannot be canonicalized: an argument holds a whole number outside the 64-bit "
        "range, which has no exact JSON reading: write it as text"
    )
    assert "100000000000000000007" not in str(decision)


WIDE_AMOUNTS = (2**64, 10**20 + 1, 10**20 + 7, -(2**63) - 1)


@pytest.mark.parametrize("amount", WIDE_AMOUNTS, ids=repr)
def test_client_call_signers_refuse_an_amount_past_64_bits(amount, monkeypatch):
    """Every client that signs a call by its arguments reads them as the guard
    does, so two amounts never share one credential."""
    from vouch.integrations import adk, n8n
    from vouch.servers.connect import CallSigner

    arguments = {"amount": amount, "to": "bob"}
    with pytest.raises(ValueError, match="outside the 64-bit range"):
        CallSigner("bank").intent("pay", arguments)
    with pytest.raises(ValueError, match="outside the 64-bit range"):
        adk._canonical_args(arguments)
    # An argument JCS cannot hold is still put in by its repr, but the wide
    # number is not turned into text that a text argument could match.
    with pytest.raises(ValueError, match="outside the 64-bit range"):
        adk._canonical_args({"amount": amount, "when": object()})
    with pytest.raises(ValueError, match="outside the 64-bit range"):
        n8n._item_intent(arguments)
    keys, _ = identity()
    monkeypatch.setenv("VOUCH_KEY", keys.private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", keys.did)
    with pytest.raises(ValueError, match="outside the 64-bit range"):
        n8n.N8NHelper.sign_workflow_item(arguments)


def test_the_n8n_snippet_needs_only_a_key(monkeypatch):
    """The pasted snippet leaves the key to sign_workflow_item, which takes a
    key with no VOUCH_DID: the DID then comes from the key."""
    from vouch.integrations import n8n

    snippet = n8n.N8NHelper.get_code_node_snippet()
    assert "N8NHelper.sign_workflow_item(item.json)" in snippet
    assert "os.environ" not in snippet and "must be set" not in snippet
    keys, _ = identity()
    monkeypatch.setenv("VOUCH_KEY", keys.private_key_jwk)
    monkeypatch.delenv("VOUCH_DID", raising=False)
    token = json.loads(n8n.N8NHelper.sign_workflow_item({"order_id": "A-1001"}))
    assert token["issuer"].startswith("did:")
    monkeypatch.delenv("VOUCH_KEY")
    with pytest.raises(RuntimeError, match="VOUCH_KEY not set"):
        n8n.N8NHelper.sign_workflow_item({"order_id": "A-1001"})


def test_client_call_signers_keep_amounts_inside_64_bits_apart():
    from vouch.integrations import adk, n8n
    from vouch.servers.connect import CallSigner

    signer = CallSigner("bank")
    for a, b in ((2**64 - 1, 2**64 - 2), (2**63, 2**63 + 1), (-(2**63), -(2**63) + 1)):
        assert signer.intent("pay", {"amount": a}) != signer.intent("pay", {"amount": b})
        assert adk._canonical_args({"amount": a}) != adk._canonical_args({"amount": b})
        assert n8n._item_intent({"amount": a}) != n8n._item_intent({"amount": b})
    assert adk._canonical_args({"amount": "100000000000000000001"}) == (
        '{"amount":"100000000000000000001"}'
    )
    # A value JCS cannot hold is still hashed by its repr.
    assert adk._canonical_args({"when": 1, "o": types.SimpleNamespace()}).startswith(
        '{"o":"namespace'
    )


def test_a_langchain_client_refuses_an_amount_past_64_bits():
    from vouch.integrations.langchain.mcp import SignEachCall

    _, signer = identity()
    client = SignEachCall(
        connection={"transport": "stdio", "command": "x"}, signer=signer, target="bank"
    )
    for amount in WIDE_AMOUNTS:
        with pytest.raises(ValueError, match="outside the 64-bit range"):
            client._resource_for("pay", {"amount": amount, "to": "bob"}, None)
    assert client._resource_for("pay", {"amount": 2**64 - 1}, None) == (
        '{"amount":18446744073709551615}'
    )


def test_an_adk_tool_with_an_amount_past_64_bits_never_runs():
    from vouch.autosign import SigningRefusedError
    from vouch.integrations.adk import VouchIntegrator

    _, agent = identity()
    ran = []
    logged = []

    def pay(to: str, amount: int) -> str:
        ran.append(amount)
        return "paid"

    integrator = VouchIntegrator(signer=agent)
    integrator._log_to_cloud = lambda entry, level: logged.append(entry)  # type: ignore[method-assign]
    [tool] = integrator.sign_tools([pay])
    for amount in (10**20 + 1, 10**20 + 7, 2**64):
        with pytest.raises(SigningRefusedError, match="outside the 64-bit range") as refused:
            tool("bob", amount)
        # The log keeps no argument value, the refusal included.
        assert str(amount) not in logged[-1].error
        assert str(amount) not in str(refused.value)
    assert ran == []
    assert all(e.args_hash is None and not e.execution_allowed for e in logged)
    assert tool("bob", 2**64 - 1) == "paid"
    assert logged[-1].args_hash.startswith("sha256:")


def test_a_float_whole_number_past_64_bits_is_refused_when_signed():
    """A float such as 1e20 is written by RFC 8785 as the whole number, so a
    record signed with it would not verify once copied in that form. It is
    refused when signed, as in JavaScript and Go, with the digits they show."""
    from vouch import _corecall, autosign

    keys, signer = identity()
    method = f"{keys.did}#key-1"
    shown = {
        1e20: "100000000000000000000",
        2.0**64: "18446744073709552000",
        -(2.0**63) - 4096: "-9223372036854780000",
        -9.99e20: "-999000000000000000000",
    }
    for value, digits in shown.items():
        document = {"@context": ["https://www.w3.org/ns/credentials/v2"], "n": value}
        with pytest.raises(ValueError) as refused:
            data_integrity.build_proof(document, signer._raw_priv, method)
        assert str(refused.value) == (
            f"the whole number {digits} is outside the 64-bit range, so it has no exact JSON "
            "reading"
        )
        with pytest.raises(_corecall.WholeNumberError) as by_check:
            autosign.check_signable({"action": "a", "target": "t", "resource": "r", "n": value})
        assert str(by_check.value) == str(refused.value)
        # A record made with it before keeps verifying.
        _corecall.check_whole_numbers(document)
    old = lossy_proof(
        {"@context": ["https://www.w3.org/ns/credentials/v2"], "n": 2.0**64, "m": 1e20}, signer
    )
    assert data_integrity.verify_proof(old, signer._raw_priv.public_key()) is True
    # Any sequence is written as a list, so it is checked as one.
    import array
    import collections

    for held in (
        collections.deque([1e20]),
        array.array("d", [1e20]),
        collections.UserList([1e20]),
        (1, [collections.deque([2.0**64])]),
        range(2**64, 2**64 + 1),
    ):
        document = {"@context": ["https://www.w3.org/ns/credentials/v2"], "n": held}
        with pytest.raises(_corecall.WholeNumberError):
            data_integrity.build_proof(document, signer._raw_priv, method)
        with pytest.raises(ValueError, match="outside the 64-bit range"):
            signer.sign({"action": "pay", "target": "t", "resource": "r", "n": held})
        with pytest.raises(_corecall.WholeNumberError):
            autosign.check_signable({"action": "a", "target": "t", "resource": "r", "n": held})
    # A float whose JSON digits are its exact value, any float with a
    # fraction, and from 1e21 up (RFC 8785 keeps the exponent there), it is
    # signed as before.
    for value in (2.0**53, -(2.0**53), 1e18, 1.5, 1e-7, 1.5e19, 1e21, -1e21, 1e25, 1e300):
        document = {"@context": ["https://www.w3.org/ns/credentials/v2"], "n": value}
        signed = dict(
            document, proof=data_integrity.build_proof(document, signer._raw_priv, method)
        )
        copied = json.loads(jcs.canonicalize(signed))
        assert data_integrity.verify_proof(copied, signer._raw_priv.public_key()) is True


FLOAT = 1.2345678901234567e19  # exactly 12345678901234567168
FLOAT_DIGITS = 12345678901234567000  # what RFC 8785 writes for it
FLOAT_MESSAGE = (
    "the float 1.2345678901234567e+19 is written in JSON as 12345678901234567000, which is "
    "not its exact value: write it as an int or as text"
)


@pytest.mark.parametrize("value", [FLOAT, 2.0**64 - 4096, -(2.0**62), [1, {"x": FLOAT}]])
def test_a_float_whose_digits_are_another_whole_number_is_refused_when_signed(tmp_path, value):
    """From 2^53 up, a whole float's shortest digits may not be its exact
    value: RFC 8785 writes 1.2345678901234567e19 as 12345678901234567000.
    That int fits 64 bits, so one signature would hold for both. A new record
    refuses such a float; a record made with one before keeps verifying."""
    from vouch import _corecall, autosign

    keys, signer = identity()
    method = f"{keys.did}#key-1"
    document = {"@context": ["https://www.w3.org/ns/credentials/v2"], "n": value}
    with pytest.raises(_corecall.WholeNumberError, match="is written in JSON as"):
        data_integrity.build_proof(document, signer._raw_priv, method)
    with pytest.raises(ValueError, match="is written in JSON as"):
        signer.sign({"action": "pay", "target": "t", "resource": "r", "n": value})
    with pytest.raises(_corecall.WholeNumberError):
        autosign.check_signable({"action": "a", "target": "t", "resource": "r", "n": value})
    for trail in (at.AuditTrail(), at.AuditTrail(str(tmp_path / "t.jsonl"))):
        with pytest.raises(ValueError, match="is written in JSON as"):
            trail.append("pay", metadata={"amount": value})
        assert len(trail) == 0
    # A record made before still verifies: verify reads the float as a double.
    _corecall.check_whole_numbers(document)
    old = lossy_proof(document, signer)
    assert data_integrity.verify_proof(old, signer._raw_priv.public_key()) is True


def test_one_signature_never_covers_a_float_and_a_nearby_int():
    """The int RFC 8785 writes for such a float is signed as itself, and the
    float is refused, so no record verifies for both."""
    keys, signer = identity()
    method = f"{keys.did}#key-1"
    with pytest.raises(ValueError) as refused:
        data_integrity.build_proof(
            {"@context": ["https://www.w3.org/ns/credentials/v2"], "amount": FLOAT},
            signer._raw_priv,
            method,
        )
    assert str(refused.value) == FLOAT_MESSAGE
    document = {"@context": ["https://www.w3.org/ns/credentials/v2"], "amount": FLOAT_DIGITS}
    signed = dict(document, proof=data_integrity.build_proof(document, signer._raw_priv, method))
    public = signer._raw_priv.public_key()
    assert data_integrity.verify_proof(copy.deepcopy(signed), public) is True
    for changed in (FLOAT_DIGITS + 1, 12345678901234567168):
        edited = copy.deepcopy(signed)
        edited["amount"] = changed
        assert data_integrity.verify_proof(edited, public) is False
    # A trail export holds the int exactly, and an edit breaks it.
    trail = at.AuditTrail()
    with pytest.raises(ValueError, match="is written in JSON as"):
        trail.append("pay", metadata={"amount": FLOAT})
    trail.append("pay", metadata={"amount": FLOAT_DIGITS})
    export = at.signed_export(trail, signer)
    assert at.verify_export(export, keys.public_key_jwk) == (True, [])
    edited = copy.deepcopy(export)
    edited["entries"][0]["metadata"]["amount"] = FLOAT_DIGITS + 1
    assert at.verify_export(edited, keys.public_key_jwk)[0] is False


def test_a_new_commitment_refuses_a_float_whose_digits_are_another_whole_number():
    """A committer could otherwise open one commitment as either value. The
    check of an opening is unchanged, so a commitment made before still
    opens."""
    from vouch.profiles.pacing import _common, dissent

    _, signer = identity()
    with pytest.raises(ValueError, match="is written in JSON as"):
        oc.commit_outcome(signer, claim={"bid": FLOAT}, settlement=TERMS, private=True)
    with pytest.raises(ValueError, match="is written in JSON as"):
        oc.commit_outcome(signer, claim={"bid": FLOAT}, settlement=TERMS)
    commitment, secret = oc.commit_outcome(
        signer, claim={"bid": FLOAT_DIGITS}, settlement=TERMS, private=True
    )
    assert secret["claim"] == {"bid": FLOAT_DIGITS}
    blinding = b"b" * 16
    with pytest.raises(_common.PacingError, match="no exact JSON form") as refused:
        _common.blinded_commitment({"v": FLOAT}, blinding, new=True)
    assert "12345678901234567" not in str(refused.value)
    with pytest.raises(_common.PacingError, match="no exact JSON form"):
        dissent.register_concern(
            {"subjectDescriptor": "s", "bid": FLOAT},
            escrow_public_key=b"e" * 32,
            registry_salt=b"s" * 16,
            blinding=blinding,
        )
    # Checking an opening reads the float as before.
    assert _common.blinded_commitment({"v": FLOAT}, blinding) == _common.blinded_commitment(
        {"v": FLOAT_DIGITS}, blinding
    )
    assert _common.blinded_commitment({"v": FLOAT_DIGITS}, blinding, new=True)


def test_a_robot_record_refuses_a_float_whole_number_past_64_bits():
    """The robotics builders sign in the core: they refuse such a float as
    build_proof does, and as TypeScript and Go do."""
    from vouch import _corecall
    from vouch.profiles.robotics import perception_consensus as pc
    from vouch.profiles.robotics import provenance

    _, signer = identity("agent.example.com")
    for value in (1e20, 2.0**64, -9.99e20, [1, {"x": 1e20}]):
        with pytest.raises(_corecall.WholeNumberError, match="outside the 64-bit range"):
            pc.build_perception_claim(
                signer, scene_nonce="n1", feature="mass", value=value, epoch=1
            )
        with pytest.raises(_corecall.WholeNumberError, match="outside the 64-bit range"):
            provenance.build_provenance_attestation(
                signer,
                robot_did="did:web:r.example",
                model_name="m",
                weights_hash="u" + "A" * 43,
                safety_policy="p",
                config={"x": value},
            )
    for value in (1.5, 1.5e19, 1e21, 1e25):
        claim = pc.build_perception_claim(
            signer, scene_nonce="n1", feature="mass", value=value, epoch=1
        )
        assert "proof" in claim


@pytest.mark.parametrize(
    "extra",
    [2**64, -(2**63) - 1, 10**400, [{"n": 10**30}]],
    ids=["2^64", "below -2^63", "10^400", "nested"],
)
def test_a_did_document_with_a_wide_number_still_gives_its_key(extra):
    """A DID document is not a signed record, and its key rules read no
    number: one past 64 bits anywhere in it changes nothing."""
    from vouch.did.web import DIDDocument

    did = "did:web:agent.example.com"
    key = NUMBERS["publicKeyMultibase"]
    method = {
        "id": did + "#key-1",
        "type": "Multikey",
        "controller": did,
        "publicKeyMultibase": key,
    }

    def document(**more):
        return {"id": did, "verificationMethod": [method], "assertionMethod": ["#key-1"], **more}

    plain = DIDDocument.from_json(document())
    expected = plain.assertion_key(did, did + "#key-1", "Ed25519")
    service = [
        {"id": did + "#s", "type": "X", "serviceEndpoint": "https://a.example", "max": extra}
    ]
    for doc in (
        document(service=service),
        document(verificationMethod=[dict(method, revokedAt=extra)]),
    ):
        wide = DIDDocument.from_json(doc)
        assert wide.assertion_key(did, did + "#key-1", "Ed25519") == expected
        assert wide.publishes_mldsa_assertion_key(did) is False
        assert wide.publishes_slhdsa128_assertion_key(did) is False
    # A number where the rules want text is still refused, as before.
    for bad in (document(id=2**64), document(verificationMethod=[dict(method, controller=2**64)])):
        with pytest.raises(ValueError) as refused:
            DIDDocument.from_json(bad).assertion_key(did, did + "#key-1", "Ed25519")
        assert "64-bit" not in str(refused.value)


# ---------------------------------------------------------------------------
# The trail's lock file, which every language takes around a write
# ---------------------------------------------------------------------------


def _ended_pid() -> int:
    done = subprocess.run(
        [sys.executable, "-c", "import os; print(os.getpid())"], capture_output=True
    )
    return int(done.stdout)


def test_a_write_holds_the_lock_file_and_lets_it_go(tmp_path):
    from vouch.accountability import audit_trail as at

    path = str(tmp_path / "audit.jsonl")
    trail = at.AuditTrail(path)
    seen = []
    real = at._locked

    def spy(fd, shared=False):
        seen.append(open(path + ".lock").read())
        return real(fd, shared=shared)

    at._locked, saved = spy, real
    try:
        trail.append("a")
    finally:
        at._locked = saved
    assert seen == [f"{os.getpid()}@{__import__('socket').gethostname()}"]
    assert not os.path.exists(path + ".lock")


def test_a_lock_held_by_a_live_program_waits_then_refuses(tmp_path, monkeypatch):
    from vouch.accountability import audit_trail as at

    path = str(tmp_path / "audit.jsonl")
    trail = at.AuditTrail(path)
    trail.append("a")
    lock = path + ".lock"
    with open(lock, "w") as f:
        f.write(f"{os.getppid()}@{__import__('socket').gethostname()}")
    monkeypatch.setattr(at, "_LOCK_WAIT", 0.2)
    with pytest.raises(TimeoutError, match="stays locked by another program"):
        trail.append("b")
    assert len(at.load_trail(path)) == 1
    assert os.path.exists(lock)
    os.unlink(lock)
    trail.append("b")
    assert len(at.load_trail(path)) == 2


def test_a_lock_of_another_computer_is_refused_at_once(tmp_path):
    from vouch.accountability import audit_trail as at

    path = str(tmp_path / "audit.jsonl")
    with open(path + ".lock", "w") as f:
        f.write("4242@another-host.example")
    with pytest.raises(TimeoutError) as error:
        at.AuditTrail(path).append("a")
    assert str(error.value) == (
        "the audit trail is locked by program 4242 on another-host.example. "
        f"If that program has surely ended, delete {path}.lock"
    )
    assert open(path + ".lock").read() == "4242@another-host.example"


@pytest.mark.skipif(os.name == "nt", reason="Windows never clears a lock by itself")
def test_a_lock_left_by_an_ended_program_is_cleared(tmp_path):
    from vouch.accountability import audit_trail as at

    path = str(tmp_path / "audit.jsonl")
    with open(path + ".lock", "w") as f:
        f.write(f"{_ended_pid()}@{__import__('socket').gethostname()}")
    at.AuditTrail(path).append("a")
    assert len(at.load_trail(path)) == 1
    assert not os.path.exists(path + ".lock")
    assert not [n for n in os.listdir(tmp_path) if ".stale." in n]


def test_only_its_own_lock_is_let_go(tmp_path):
    from vouch.accountability import audit_trail as at

    path = str(tmp_path / "audit.jsonl")
    other = f"{os.getppid()}@{__import__('socket').gethostname()}"
    with at._lock_file(path):
        os.unlink(path + ".lock")
        with open(path + ".lock", "w") as f:
            f.write(other)
    assert open(path + ".lock").read() == other


@pytest.mark.skipif(os.name == "nt", reason="Windows never clears a lock by itself")
def test_a_lock_that_was_taken_away_does_not_come_back(tmp_path, monkeypatch):
    """Two writers saw the same ended program. The first cleared it and took
    the lock; when the second takes that one away, the first may be done."""
    from vouch.accountability import audit_trail as at

    lock = str(tmp_path / "audit.jsonl.lock")
    stale = f"{_ended_pid()}@{__import__('socket').gethostname()}"
    live = f"{os.getppid()}@{__import__('socket').gethostname()}"
    with open(lock, "w") as f:
        f.write(live)
    monkeypatch.setattr(at, "_read_lock", lambda path: (stale, False))
    assert at._clear_stale_lock(lock) is True
    assert os.listdir(tmp_path) == []


@pytest.mark.skipif(os.name == "nt", reason="Windows moves nothing over an open file")
def test_a_turn_that_was_not_ended_gives_the_trail_a_new_file(tmp_path):
    from vouch.accountability import audit_trail as at

    path = tmp_path / "audit.jsonl"
    trail = at.AuditTrail(str(path))
    trail.append("a")
    path.chmod(0o640)
    with path.open("ab") as slow:
        (tmp_path / "audit.jsonl.lock.turn.7.aa").touch()
        trail.append("b")
        assert os.fstat(slow.fileno()).st_ino != path.stat().st_ino
        assert path.stat().st_mode & 0o777 == 0o640
        slow.write(b"late\n")
    trail.append("c")
    assert [e.action for e in at.load_trail(str(path)).entries] == ["a", "b", "c"]
    assert os.listdir(tmp_path) == ["audit.jsonl"]


@pytest.mark.skipif(os.name == "nt", reason="Windows moves nothing over an open file")
def test_a_trail_opens_while_its_file_is_replaced(tmp_path, monkeypatch):
    from vouch.accountability import audit_trail as at

    path, copy = tmp_path / "audit.jsonl", tmp_path / "copy"
    at.AuditTrail(str(path)).append("a")
    real = os.open

    def opened(name, *rest):
        fd = real(name, *rest)
        if name == str(path):
            copy.write_bytes(path.read_bytes())
            copy.chmod(0o600)
            os.replace(copy, path)
        return fd

    with monkeypatch.context() as patch:
        patch.setattr(at.os, "open", opened)
        trail = at.AuditTrail(str(path))
        with pytest.raises(ValueError, match="taken away while it was opened"):
            at._open_regular(str(path), os.O_RDWR)
    trail.append("b")
    assert len(at.load_trail(str(path))) == 2


@pytest.mark.skipif(os.name == "nt", reason="Windows moves nothing over an open file")
def test_a_turn_that_cannot_be_ended_for_another_says_what_to_do(tmp_path, monkeypatch):
    from vouch.accountability import audit_trail as at

    path = tmp_path / "audit.jsonl"
    trail = at.AuditTrail(str(path))
    trail.append("a")
    (tmp_path / "audit.jsonl.lock.turn.7.aa").touch()

    def no_space(new, old):
        raise OSError(errno.ENOSPC, "No space left on device")

    with monkeypatch.context() as patch:
        patch.setattr(at.os, "replace", no_space)
        for _ in range(2):
            with pytest.raises(OSError, match="No space left on device.*delete .*lock.turn"):
                trail.append("b")
    assert sorted(os.listdir(tmp_path)) == ["audit.jsonl", "audit.jsonl.lock.turn.7.aa"]
    trail.append("b")
    assert len(at.load_trail(str(path))) == 2
    assert os.listdir(tmp_path) == ["audit.jsonl"]


@pytest.mark.skipif(os.name == "nt", reason="Windows moves nothing over an open file")
def test_a_trail_opened_while_a_copy_is_made_takes_what_the_copy_holds(tmp_path):
    from vouch.accountability import audit_trail as at

    path = tmp_path / "audit.jsonl"
    writer = at.AuditTrail(str(path))
    writer.append("a")
    copied = path.read_bytes()
    writer.append("late")
    copy = tmp_path / "audit.jsonl.lock.copy.7.aa"
    copy.write_bytes(copied)
    copy.chmod(0o600)
    move = threading.Timer(0.2, os.replace, (copy, path))
    move.start()
    trail = at.AuditTrail(str(path))
    move.join()
    trail.append("b")
    assert [e.action for e in at.load_trail(str(path)).entries] == ["a", "b"]


def _opened_during_a_long_pause(tmp_path, monkeypatch, end=b""):
    """A trail opened with a line that a copy, still not in place, lacks."""
    from vouch.accountability import audit_trail as at

    path = tmp_path / "audit.jsonl"
    writer = at.AuditTrail(str(path))
    writer.append("a")
    writer.append("b")
    copied = path.read_bytes()
    writer.append("late")
    copy = tmp_path / "audit.jsonl.lock.copy.7.aa"
    copy.write_bytes(copied)
    copy.chmod(0o600)
    with path.open("ab") as f:
        f.write(end)
    monkeypatch.setattr(at, "_READ_TRIES", 3)
    trail = at.AuditTrail(str(path))
    assert [e.action for e in trail.entries] == ["a", "b", "late"]
    return path, copy, trail


@pytest.mark.skipif(os.name == "nt", reason="Windows moves nothing over an open file")
def test_a_writer_goes_on_after_a_copy_that_took_seconds(tmp_path):
    from vouch.accountability import audit_trail as at

    path = tmp_path / "audit.jsonl"
    writer = at.AuditTrail(str(path))
    writer.append("a")
    copied = path.read_bytes()
    writer.append("late")
    copy = tmp_path / "audit.jsonl.lock.copy.7.aa"
    copy.write_bytes(copied)
    copy.chmod(0o600)
    move = threading.Timer(3, os.replace, (copy, path))
    move.start()
    trail = at.AuditTrail(str(path))
    assert move.is_alive()
    move.join()
    trail.append("b")
    trail.append("c")
    assert [e.action for e in at.load_trail(str(path)).entries] == ["a", "b", "c"]


@pytest.mark.skipif(os.name == "nt", reason="Windows moves nothing over an open file")
@pytest.mark.parametrize("fork", ["changed", "missing", "after the first append"])
def test_a_fork_is_refused_after_a_copy_that_took_seconds(tmp_path, monkeypatch, fork):
    from vouch.accountability import audit_trail as at

    path, copy, trail = _opened_during_a_long_pause(tmp_path, monkeypatch)
    lines = copy.read_bytes().splitlines(keepends=True)
    if fork == "after the first append":
        os.replace(copy, path)
        trail.append("c")
        path.write_bytes(b"".join(lines))
    else:
        copy.write_bytes(lines[0])
        if fork == "changed":
            at.AuditTrail(str(copy)).append("other")
        os.replace(copy, path)
    before = path.read_bytes()
    with pytest.raises(ValueError, match="truncated|forked.*open the trail again"):
        trail.append("d")
    assert path.read_bytes() == before


@pytest.mark.skipif(os.name == "nt", reason="Windows moves nothing over an open file")
def test_a_trail_that_ends_in_empty_lines_opens_during_a_copy(tmp_path, monkeypatch):
    from vouch.accountability import audit_trail as at

    path, copy, trail = _opened_during_a_long_pause(tmp_path, monkeypatch, b"\n\n")
    os.replace(copy, path)
    trail.append("c")
    assert [e.action for e in at.load_trail(str(path)).entries] == ["a", "b", "c"]


def test_a_copy_that_nobody_finishes_does_not_hold_up_a_reader(tmp_path, monkeypatch):
    from vouch.accountability import audit_trail as at

    monkeypatch.setattr(at, "_READ_TRIES", 3)
    path = tmp_path / "audit.jsonl"
    at.AuditTrail(str(path)).append("a")
    (tmp_path / "audit.jsonl.lock.copy.7.aa").touch()
    assert len(at.AuditTrail(str(path))) == 1


@pytest.mark.skipif(os.name == "nt", reason="Windows moves nothing over an open file")
def test_a_writer_that_lost_its_turn_ends_no_other_turn(tmp_path, monkeypatch):
    from vouch.accountability import audit_trail as at

    path = tmp_path / "audit.jsonl"
    at.AuditTrail(str(path)).append("a")
    slow, late, last = (at._Turn(str(path)) for _ in range(3))
    slow.begin()
    others = at._Turn._others

    def looked(turn):
        found = others(turn)
        if turn is late:
            # Another turn begins and copies the trail before this one goes on.
            last.begin()
        return found

    monkeypatch.setattr(at._Turn, "_others", looked)
    before = path.stat().st_ino
    with pytest.raises(at._TurnLost):
        late.begin()
    last.check()
    assert path.stat().st_ino != before
    with pytest.raises(at._TurnLost):
        slow.check()
    # What the late one marked stays until a turn has made a copy.
    new = at._Turn(str(path))
    new.begin()
    with pytest.raises(at._TurnLost):
        last.check()
    for turn in (slow, late, last, new):
        turn.end()
    assert os.listdir(tmp_path) == ["audit.jsonl"]


def test_the_case_of_a_name_does_not_count_on_a_mac_and_on_windows(monkeypatch):
    from vouch._paths import name_after

    for system, end in (("darwin", ".AB"), ("win32", ".AB"), ("linux", None)):
        monkeypatch.setattr(sys, "platform", system)
        assert name_after("Limits.json.AB", "limits.JSON") == end
        assert name_after("limits.json.ab", "limits.json") == ".ab"
        assert name_after("limits.jso", "limits.json") is None


WRITERS = textwrap.dedent(
    """
    import sys
    from vouch.accountability.audit_trail import AuditTrail
    trail = AuditTrail(sys.argv[1])
    for i in range(20):
        trail.append(sys.argv[2] + str(i))
    """
)


@pytest.mark.skipif(os.name == "nt", reason="Windows never clears a lock by itself")
def test_three_writers_racing_for_a_stale_lock_keep_one_chain(tmp_path):
    from vouch.accountability import audit_trail as at

    path = str(tmp_path / "audit.jsonl")
    at.AuditTrail(path).append("first")
    with open(path + ".lock", "w") as f:
        f.write(f"{_ended_pid()}@{__import__('socket').gethostname()}")
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    writers = [
        subprocess.Popen([sys.executable, "-c", WRITERS, path, name], env=env) for name in "abc"
    ]
    assert [w.wait(timeout=120) for w in writers] == [0, 0, 0]
    assert len(at.load_trail(path)) == 61
    assert not os.path.exists(path + ".lock")


def test_a_lock_with_no_owner_is_cleared_only_when_a_minute_old(tmp_path, monkeypatch):
    from vouch.accountability import audit_trail as at

    path = str(tmp_path / "audit.jsonl")
    lock = path + ".lock"
    open(lock, "w").close()
    monkeypatch.setattr(at, "_LOCK_WAIT", 0.2)
    with pytest.raises(TimeoutError, match="stays locked"):
        at.AuditTrail(path).append("a")
    old = time.time() - 61
    os.utime(lock, (old, old))
    at.AuditTrail(path).append("a")
    assert not os.path.exists(lock)


def test_no_part_made_lock_file_is_left_behind(tmp_path):
    from vouch.accountability import audit_trail as at

    path = str(tmp_path / "audit.jsonl")
    trail = at.AuditTrail(path)
    for i in range(3):
        trail.append(f"a{i}")
    assert os.listdir(tmp_path) == ["audit.jsonl"]


def test_a_folder_without_links_still_gets_a_lock(tmp_path, monkeypatch):
    from vouch.accountability import audit_trail as at

    def no_links(src, dst):
        raise OSError(errno.EPERM, "links are not allowed here")

    monkeypatch.setattr(at.os, "link", no_links)
    path = str(tmp_path / "audit.jsonl")
    seen = []
    real = at._locked

    def spy(fd, shared=False):
        seen.append(open(path + ".lock").read())
        return real(fd, shared=shared)

    monkeypatch.setattr(at, "_locked", spy)
    at.AuditTrail(path).append("a")
    assert seen == [f"{os.getpid()}@{__import__('socket').gethostname()}"]
    assert os.listdir(tmp_path) == ["audit.jsonl"]
    assert at._make_lock(path + ".lock", "1@x") is True
    assert at._make_lock(path + ".lock", "2@x") is False


def test_a_release_tries_again_then_names_the_lock(tmp_path, monkeypatch, caplog):
    from vouch.accountability import audit_trail as at

    lock = str(tmp_path / "audit.jsonl.lock")
    me = f"{os.getpid()}@{__import__('socket').gethostname()}"
    real_unlink = os.unlink
    failures = [2]

    def busy(path, *args, **kwargs):
        if path == lock and failures[0]:
            failures[0] -= 1
            raise PermissionError(errno.EACCES, "in use")
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(at.os, "unlink", busy)
    with open(lock, "w") as f:
        f.write(me)
    at._release_lock(lock, me)
    assert not os.path.exists(lock)

    failures[0] = 10**6
    monkeypatch.setattr(at, "_RELEASE_WAIT", 0.1)
    with open(lock, "w") as f:
        f.write(me)
    with caplog.at_level("WARNING", logger=at.__name__):
        at._release_lock(lock, me)
    assert f"the audit trail's lock file {lock} could not be deleted" in caplog.text


def test_the_windows_process_check(monkeypatch):
    """OpenProcess with no such process: ended. Access denied: running. An
    exit code other than STILL_ACTIVE: ended."""
    import ctypes

    from vouch.accountability import audit_trail as at

    class Call:
        def __init__(self, run):
            self.run = run

        def __call__(self, *args):
            return self.run(*args)

    def kernel(handle, error, code):
        def get_exit_code(h, out):
            out._obj.value = code
            return 1

        k = types.SimpleNamespace(
            OpenProcess=Call(lambda *a: handle),
            GetExitCodeProcess=Call(get_exit_code),
            CloseHandle=Call(lambda h: 1),
        )
        monkeypatch.setattr(ctypes, "WinDLL", lambda *a, **k2: k, raising=False)
        monkeypatch.setattr(ctypes, "get_last_error", lambda: error, raising=False)

    kernel(None, 87, 0)
    assert at._windows_process_ended(1234) is True
    kernel(None, 5, 0)
    assert at._windows_process_ended(1234) is False
    kernel(7, 0, 259)
    assert at._windows_process_ended(1234) is False
    kernel(7, 0, 0)
    assert at._windows_process_ended(1234) is True


def test_a_stale_lock_that_cannot_be_moved_waits_then_refuses(tmp_path, monkeypatch):
    from vouch.accountability import audit_trail as at

    path = str(tmp_path / "audit.jsonl")
    with open(path + ".lock", "w") as f:
        f.write(f"{_ended_pid()}@{__import__('socket').gethostname()}")

    def not_ours(src, dst):
        raise PermissionError(errno.EPERM, "not ours to move")

    monkeypatch.setattr(at.os, "rename", not_ours)
    monkeypatch.setattr(at, "_LOCK_WAIT", 0.3)
    started = time.monotonic()
    with pytest.raises(TimeoutError, match=f"If no program is writing it, delete {path}.lock"):
        at.AuditTrail(path).append("a")
    assert time.monotonic() - started >= 0.25


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root reads every file")
def test_a_lock_this_user_cannot_read_is_refused_at_once_naming_it(tmp_path):
    from vouch.accountability import audit_trail as at

    path = str(tmp_path / "audit.jsonl")
    lock = path + ".lock"
    with open(lock, "w") as f:
        f.write("1@x")
    os.chmod(lock, 0)
    old = time.time() - 120
    os.utime(lock, (old, old))
    try:
        with pytest.raises(TimeoutError) as error:
            at.AuditTrail(path).append("a")
        assert str(error.value) == (
            f"the audit trail's lock file {lock} cannot be read, so another program may "
            f"hold it. If no program is writing the trail, delete {lock}"
        )
        assert os.path.exists(lock)
    finally:
        os.chmod(lock, 0o600)


def test_no_part_file_is_left_when_writing_it_fails(tmp_path, monkeypatch):
    from vouch.accountability import audit_trail as at

    def no_space(fd, data):
        raise OSError(errno.ENOSPC, "no space")

    monkeypatch.setattr(at, "_write_all", no_space)
    with pytest.raises(OSError, match="no space"):
        at._make_lock(str(tmp_path / "audit.jsonl.lock"), "1@x")
    assert os.listdir(tmp_path) == []


def test_a_lock_being_deleted_that_refuses_access_means_wait(tmp_path, monkeypatch):
    from vouch.accountability import audit_trail as at

    lock = str(tmp_path / "audit.jsonl.lock")
    with open(lock, "w") as f:
        f.write("1@x")

    def denied(*args, **kwargs):
        raise PermissionError(errno.EACCES, "pending delete")

    monkeypatch.setattr(at.os, "link", denied)
    assert at._make_lock(lock, "2@x") is False
    assert sorted(os.listdir(tmp_path)) == ["audit.jsonl.lock"]


def test_leftover_part_files_of_its_own_are_cleared_once_a_minute_old(tmp_path):
    from vouch.accountability import audit_trail as at

    old = time.time() - 61
    for name in (
        "audit.jsonl.lock.new.1.aa",
        "audit.jsonl.lock.stale.1.bb",
        "audit.jsonl.lock.new.2.cc",
    ):
        (tmp_path / name).write_text("1@x")
    for name in ("audit.jsonl.lock.new.1.aa", "audit.jsonl.lock.stale.1.bb"):
        os.utime(tmp_path / name, (old, old))
    at.AuditTrail(str(tmp_path / "audit.jsonl")).append("a")
    assert sorted(os.listdir(tmp_path)) == ["audit.jsonl", "audit.jsonl.lock.new.2.cc"]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes here")
def test_a_pipe_in_the_locks_place_is_refused_without_waiting_on_it(tmp_path):
    from vouch.accountability import audit_trail as at

    path = str(tmp_path / "audit.jsonl")
    lock = path + ".lock"
    os.mkfifo(lock)
    started = time.monotonic()
    with pytest.raises(TimeoutError, match="cannot be read, so another program may hold it"):
        at.AuditTrail(path).append("a")
    assert time.monotonic() - started < 5


def test_a_part_file_that_cannot_be_made_is_refused_in_the_cores_words(tmp_path, monkeypatch):
    from vouch.accountability import audit_trail as at

    real_open = os.open
    lock = str(tmp_path / "audit.jsonl.lock")

    def denied(name, *args, **kwargs):
        if ".lock.new." in str(name):
            raise PermissionError(errno.EACCES, "Permission denied")
        return real_open(name, *args, **kwargs)

    monkeypatch.setattr(at.os, "open", denied)
    with pytest.raises(PermissionError) as error:
        at._make_lock(lock, "1@x")
    assert str(error.value) == (
        f"could not make the lock file of the trail file {tmp_path / 'audit.jsonl'} (permission denied)"
    )


def test_only_leftovers_named_the_way_writers_name_them_are_cleared(tmp_path):
    from vouch.accountability import audit_trail as at

    old = time.time() - 61
    kept = [
        "audit.jsonl.lock.new.important",
        "audit.jsonl.lock.stale.1.XYZ",
        "audit.jsonl.lock.new.1.ab.c",
    ]
    for name in kept + ["audit.jsonl.lock.new.12.0af"]:
        (tmp_path / name).write_text("1@x")
        os.utime(tmp_path / name, (old, old))
    at.AuditTrail(str(tmp_path / "audit.jsonl")).append("a")
    assert sorted(os.listdir(tmp_path)) == sorted(kept + ["audit.jsonl"])


def test_the_windows_handle_is_closed_when_it_cannot_become_a_descriptor(monkeypatch):
    import ctypes

    from vouch.accountability import audit_trail as at

    closed = []

    class Call:
        def __init__(self, run):
            self.run = run

        def __call__(self, *args):
            return self.run(*args)

    kernel = types.SimpleNamespace(
        CreateFileW=Call(lambda *a: 42), CloseHandle=Call(lambda h: closed.append(h) or 1)
    )
    monkeypatch.setattr(ctypes, "WinDLL", lambda *a, **k: kernel, raising=False)
    fake_msvcrt = types.SimpleNamespace(
        open_osfhandle=lambda h, flags: (_ for _ in ()).throw(OSError("no descriptors left"))
    )
    monkeypatch.setitem(sys.modules, "msvcrt", fake_msvcrt)
    with pytest.raises(OSError, match="no descriptors left"):
        at._open_lock_windows("x")
    assert closed == [42]
