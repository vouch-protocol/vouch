"""Tests for the tamper-evident audit trail and human-oversight attestation."""

import copy

import pytest

from vouch import Signer, generate_identity
from vouch.profiles.media.attribution import _pub_from_jwk
from vouch.accountability import audit_trail as at


@pytest.fixture
def signer_identity():
    ident = generate_identity(domain="auditor.example.com")
    return ident, Signer(private_key=ident.private_key_jwk, did=ident.did)


def _trail():
    t = at.AuditTrail()
    t.append(
        action="ALLOWED",
        actor="did:web:agent.example.com",
        resource="read_file",
        timestamp="2026-06-14T00:00:00Z",
    )
    t.append(
        action="BLOCKED",
        actor="did:web:agent.example.com",
        resource="run_command",
        decision="not_trusted",
        timestamp="2026-06-14T00:00:01Z",
    )
    t.append(
        action="ALLOWED",
        actor="did:web:agent.example.com",
        resource="write_file",
        timestamp="2026-06-14T00:00:02Z",
    )
    return t


def test_chain_builds_and_verifies():
    t = _trail()
    assert len(t) == 3
    ok, broken = t.verify()
    assert ok and broken is None
    # Each entry links to the previous.
    es = t.entries
    assert es[0].prev_hash == at.GENESIS_HASH
    assert es[1].prev_hash == es[0].entry_hash
    assert es[2].prev_hash == es[1].entry_hash
    assert t.head == es[2].entry_hash


def test_determinism():
    # Same inputs produce the same hashes, so the format is reproducible.
    assert _trail().head == _trail().head


def test_tampered_entry_detected():
    t = _trail()
    es = t.entries
    es[1].resource = "exfiltrate_secrets"  # edit a recorded action
    ok, broken = at.verify_entries(es)
    assert not ok and broken == 1


def test_deletion_detected():
    t = _trail()
    es = t.entries
    del es[1]  # drop the blocked event to hide it
    # Reseating seq is required for the loop; the surviving entry keeps seq=2.
    ok, broken = at.verify_entries(es)
    assert not ok


def test_signed_export_verifies(signer_identity):
    ident, signer = signer_identity
    manifest = at.signed_export(_trail(), signer)
    ok, reasons = at.verify_export(manifest, _pub_from_jwk(ident.public_key_jwk))
    assert ok, reasons


def test_signed_export_tamper_rejected(signer_identity):
    ident, signer = signer_identity
    manifest = at.signed_export(_trail(), signer)
    tampered = copy.deepcopy(manifest)
    tampered["entries"][0]["resource"] = "something_else"
    ok, reasons = at.verify_export(tampered, _pub_from_jwk(ident.public_key_jwk))
    assert not ok
    # Either the proof breaks or the chain recomputation breaks; both are fine.
    assert reasons


def test_from_flight_recorder():
    from vouch.accountability.flight_recorder import LogEntry

    logs = [
        LogEntry(
            timestamp="2026-06-14T00:00:00Z",
            event="ALLOWED",
            did="did:web:a.example.com",
            tool="read",
        ),
        LogEntry(
            timestamp="2026-06-14T00:00:01Z",
            event="BLOCKED",
            did="did:web:a.example.com",
            tool="rm",
            reason="blocked",
        ),
    ]
    t = at.AuditTrail.from_flight_recorder(logs)
    ok, _ = t.verify()
    assert ok and len(t) == 2


def test_human_oversight_attestation(signer_identity):
    ident, signer = signer_identity
    cred = at.build_human_oversight_attestation(
        signer,
        reviewer="did:web:lead.example.com",
        action_ref="abc123entryhash",
        decision="approved",
        note="checked the diff, looks safe",
    )
    assert cred["type"][-1] == at.OVERSIGHT_TYPE
    assert cred["credentialSubject"]["decision"] == "approved"
    assert at.verify_human_oversight_attestation(cred, _pub_from_jwk(ident.public_key_jwk))


def test_matches_interop_vector():
    # Lock the hash-chain format against the published test vector so other
    # language implementations can validate byte-identically.
    import json
    from pathlib import Path

    vec_path = Path(__file__).resolve().parents[1] / "test-vectors" / "audit-trail" / "vectors.json"
    vector = json.loads(vec_path.read_text())
    entries = [at.AuditEntry.from_dict(d) for d in vector["entries"]]
    # Recomputing each entry hash from its content must reproduce the vector.
    for e in entries:
        assert e.compute_hash() == e.entry_hash
    ok, broken = at.verify_entries(entries)
    assert ok and broken is None
    assert entries[-1].entry_hash == vector["head"]


def test_human_oversight_wrong_key_fails(signer_identity):
    _, signer = signer_identity
    other = generate_identity(domain="attacker.example.com")
    cred = at.build_human_oversight_attestation(
        signer,
        reviewer="did:web:lead.example.com",
        action_ref="x",
        decision="approved",
    )
    assert not at.verify_human_oversight_attestation(cred, _pub_from_jwk(other.public_key_jwk))


# ---- Wave 2 hardening -------------------------------------------------------
import json
import os
import stat
import threading


def _key(ident):
    return ident.public_key_jwk


def test_m4_reopening_continues_the_chain(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    t = at.AuditTrail(path)
    t.append("a")
    t.append("b")
    t2 = at.AuditTrail(path)  # process restart
    assert len(t2) == 2 and t2.head == t.head
    t2.append("c")
    ok, broken = at.load_trail(path).verify()
    assert ok and broken is None
    assert len(at.load_trail(path)) == 3


def test_m4_reopening_a_tampered_file_refused(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    t = at.AuditTrail(path)
    t.append("a")
    t.append("b")
    lines = open(path).read().splitlines()
    d = json.loads(lines[0])
    d["action"] = "EDITED"
    lines[0] = json.dumps(d)
    open(path, "w").write("\n".join(lines) + "\n")
    with pytest.raises(ValueError):
        at.AuditTrail(path)


def test_m4_two_writers_keep_one_chain(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    a = at.AuditTrail(path)
    b = at.AuditTrail(path)
    for i in range(3):
        a.append(f"a{i}")
        b.append(f"b{i}")
    ok, broken = at.load_trail(path).verify()
    assert ok, broken
    assert len(at.load_trail(path)) == 6


def test_m4_threads_keep_one_chain(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    at.AuditTrail(path).append("start")
    # each thread opens its own handle on the same file, like separate workers
    ths = [
        threading.Thread(target=lambda i=i: at.AuditTrail(path).append(f"x{i}")) for i in range(20)
    ]
    [x.start() for x in ths]
    [x.join() for x in ths]
    assert at.load_trail(path).verify() == (True, None)
    assert len(at.load_trail(path)) == 21


def test_l1_file_mode_is_owner_only(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    at.AuditTrail(path).append("a")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_l1_signed_head_detects_tail_truncation(tmp_path, signer_identity):
    ident, signer = signer_identity
    path = str(tmp_path / "audit.jsonl")
    t = at.AuditTrail(path)
    for x in "abcde":
        t.append(x)
    head = at.signed_head(t, signer)
    # without the head a truncated file looks fine
    lines = open(path).read().splitlines()
    open(path, "w").write("\n".join(lines[:2]) + "\n")
    assert at.load_trail(path).verify() == (True, None)
    ok, reasons = at.verify_against_head(at.load_trail(path).entries, head, _key(ident))
    assert not ok and "truncated" in reasons
    with pytest.raises(ValueError):
        at.AuditTrail(path, head=head, head_public_key=_key(ident))
    with pytest.raises(ValueError):
        at.load_trail(path, head=head, head_public_key=_key(ident))


def test_l1_signed_head_accepts_growth_and_rejects_rewrite(tmp_path, signer_identity):
    ident, signer = signer_identity
    t = _trail()
    head = at.signed_head(t, signer)
    t.append("more")
    ok, reasons = at.verify_against_head(t.entries, head, _key(ident))
    assert ok, reasons
    # replace history with a different but self-consistent chain of the same length
    other = at.AuditTrail()
    for x in "xyz":
        other.append(x)
    ok, reasons = at.verify_against_head(other.entries, head, _key(ident))
    assert not ok and "head_mismatch" in reasons
    # forged head signed by someone else
    attacker = generate_identity(domain="attacker.example.com")
    ok, reasons = at.verify_against_head(t.entries, head, _key(attacker))
    assert not ok and "head_proof_invalid" in reasons
    # a head for an empty trail cannot be replayed to hide that entries existed
    empty_head = at.signed_head(at.AuditTrail(), signer)
    assert at.verify_against_head([], empty_head, _key(ident))[0]


@pytest.mark.parametrize(
    "bad",
    [
        {"timestamp": "x"},
        {"seq": "0", "timestamp": "x", "action": "a"},
        {"seq": 0, "timestamp": 5, "action": "a"},
        {"seq": 0, "timestamp": "x", "action": "a", "metadata": [1]},
        "not a dict",
        None,
    ],
)
def test_m5_malformed_entry_gives_reason_not_exception(signer_identity, bad):
    ident, signer = signer_identity
    m = at.signed_export(_trail(), signer)
    m["entries"] = [bad]
    ok, reasons = at.verify_export(m, _key(ident))
    assert not ok and "entry_malformed:0" in reasons


def test_m5_malformed_manifest(signer_identity):
    ident, _ = signer_identity
    assert at.verify_export("x", _key(ident)) == (False, ["manifest_malformed"])
    assert at.verify_export({"entries": "x"}, _key(ident))[0] is False


def test_l6_jwk_key_accepted(signer_identity):
    ident, signer = signer_identity
    ok, reasons = at.verify_export(at.signed_export(_trail(), signer), ident.public_key_jwk)
    assert ok, reasons
    cred = at.build_human_oversight_attestation(
        signer, reviewer="did:web:alice.example.com", action_ref="x", decision="approved"
    )
    assert at.verify_human_oversight_attestation(cred, ident.public_key_jwk)


def test_d3_oversight_attestation_proves_signer_not_reviewer(signer_identity):
    ident, signer = signer_identity
    cred = at.build_human_oversight_attestation(
        signer, reviewer="did:web:alice.example.com", action_ref="x", decision="approved"
    )
    # verifies although the issuer is not the named reviewer
    assert cred["issuer"] != cred["credentialSubject"]["reviewer"]
    assert at.verify_human_oversight_attestation(cred, ident.public_key_jwk)
    assert "does not prove" in at.__doc__
