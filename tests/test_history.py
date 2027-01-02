"""One agent's history (vouch.accountability.history and `vouch history`).

Every fixture is made by the real code: an audit trail written by
AuditTrail, a flight recorder log by FlightRecorder, transparency receipts
from TransparencyLog and sign_tree_head, grants from Signer, a vitals service data
directory from HeartbeatVitals with a journal-backed LineageRegistry and
the vitals service's own revocation store, live_passes signed by sign_live_pass.
Then records are forged, edited and swapped, and each must show as FAILED.
"""

from __future__ import annotations

import asyncio
import json
import os

import pytest
from _guard_kit import identity

from vouch.accountability import history as h
from vouch.accountability.audit_trail import AuditTrail, signed_head
from vouch.accountability.flight_recorder import FlightRecorder
from vouch.accountability.transparency import TransparencyLog, sign_tree_head
from vouch.credential import sign_live_pass
from vouch.heartbeat.lineage import LineageRegistry
from vouch.heartbeat.session import HeartbeatSession
from vouch.heartbeat.vitals import HeartbeatVitals


class World:
    """An agent, its principal, a third agent, a vitals service and a log."""

    def __init__(self, tmp_path) -> None:
        self.dir = tmp_path
        self.did, self.agent = identity()
        self.boss_did, self.boss = identity()
        self.helper_did, self.helper = identity()
        self.vitals_did, self.vitals_signer = identity()
        self.log_did, self.log_signer = identity()

    def path(self, name: str) -> str:
        return str(self.dir / name)

    # -- sources ------------------------------------------------------------

    def audit_trail(self) -> str:
        path = self.path("audit.jsonl")
        trail = AuditTrail(path)
        trail.append(
            "tool_call",
            actor=self.did,
            resource="calendar/work",
            decision="allow",
            timestamp="2026-12-01T10:00:00Z",
        )
        trail.append(
            "tool_call",
            actor=self.boss_did,
            resource="ledger",
            decision="allow",
            timestamp="2026-12-01T10:01:00Z",
        )
        trail.append(
            "tool_call",
            actor=self.did,
            resource="calendar/home",
            decision="deny",
            timestamp="2026-12-01T10:02:00Z",
        )
        return path

    def audit_head(self, trail_path: str) -> str:
        """The boss keeps the trail and signs its head, stored apart from it."""
        path = self.path("audit-head.json")
        with open(path, "w") as f:
            json.dump(signed_head(AuditTrail(trail_path), self.boss), f)
        return path

    def keys(self) -> dict:
        """The signers the investigator vouches for: the boss and the vitals service."""
        return {
            self.boss_did: self.boss.get_public_key_multikey(),
            self.vitals_did: self.vitals_signer.get_public_key_multikey(),
        }

    def flight_recorder(self) -> str:
        path = self.path("flight.log")
        recorder = FlightRecorder(log_path=path)
        recorder.allowed(self.did, "send_email", {"password": "hunter2"})
        recorder.blocked(self.did, "delete_repo", "not allowed", {"repo": "secret-repo"})
        recorder.allowed(self.boss_did, "send_email", {})
        recorder.flush()
        return path

    def transparency(self) -> str:
        log = TransparencyLog()
        entries = []
        for action in ("pay", "refund"):
            credential = self.agent.sign(
                {"action": action, "target": "bank", "resource": "invoices/1"}
            )
            entries.append((log.append(credential), credential))
        other = self.boss.sign({"action": "audit", "target": "bank", "resource": "all"})
        entries.append((log.append(other), other))
        sth = sign_tree_head(self.log_signer, log, log_id=self.log_did)
        receipts = [
            {"entry": c, "index": i, "proof": log.inclusion_proof(i), "sth": sth}
            for i, c in entries
        ]
        path = self.path("transparency.jsonl")
        with open(path, "w") as f:
            for r in receipts:
                f.write(json.dumps(r) + "\n")
        return path

    def grants(self) -> str:
        folder = self.dir / "grants"
        folder.mkdir()
        received = self.boss.sign(
            {
                "action": "read",
                "target": "calendar",
                "resource": "calendar/*",
                "delegatee": self.did,
            },
            valid_seconds=3600,
        )
        issued = self.agent.sign(
            {
                "action": ["read", "list"],
                "target": "calendar",
                "resource": "calendar/work",
                "delegatee": self.helper_did,
            },
            valid_seconds=600,
        )
        unrelated = self.boss.sign(
            {"action": "x", "target": "y", "resource": "z", "delegatee": self.helper_did}
        )
        for name, value in (
            ("received.json", received),
            ("issued.json", issued),
            ("unrelated.json", unrelated),
        ):
            (folder / name).write_text(json.dumps(value))
        return str(folder)

    def vitals_dir(self) -> tuple:
        folder = self.dir / "vitals"
        folder.mkdir()
        lineage = LineageRegistry(path=str(folder / "lineage.jsonl"))
        vitals = HeartbeatVitals(
            vitals_did=self.vitals_did, session_lineage="enforce", lineage=lineage
        )
        session = HeartbeatSession(subject_did=self.did, signer=self.agent, predecessor="genesis")
        first = vitals.validate(session.build_request().to_dict())
        assert first.ok, first.reasons
        one = HeartbeatSession(subject_did=self.did, signer=self.agent, session_id="urn:uuid:one")
        two = HeartbeatSession(subject_did=self.did, signer=self.agent, session_id="urn:uuid:two")
        one.predecessor = two.predecessor = {"session": session.session_id}
        assert vitals.validate(one.build_request().to_dict()).ok
        frozen = vitals.validate(two.build_request().to_dict())
        assert frozen.reasons == ["agent_frozen"]
        # The vitals service's own revocation store writes revocations.json.
        pytest.importorskip("fastapi")
        from vouch.servers.vitals.server import _FileRevocationStore
        from vouch.status.registry import RevocationRecord

        store = _FileRevocationStore(str(folder / "revocations.json"))
        asyncio.run(
            store.add_revocation(
                RevocationRecord(
                    did=self.did,
                    revoked_at=1764590400,
                    reason="key copied",
                    revoked_by=self.vitals_did,
                )
            )
        )
        asyncio.run(
            store.add_revocation(
                RevocationRecord(did=self.boss_did, revoked_at=1764590400, reason="other")
            )
        )
        live_pass = sign_live_pass(first.live_pass, self.vitals_signer)
        live_passes = self.dir / "live_passes.json"
        live_passes.write_text(json.dumps([live_pass]))
        return str(folder), str(live_passes)

    def everything(self) -> dict:
        vitals_dir, live_passes = self.vitals_dir()
        trail = self.audit_trail()
        return dict(
            audit_trails=[trail],
            audit_heads=[self.audit_head(trail)],
            audit_head_key=self.boss.get_public_key_multikey(),
            keys=self.keys(),
            flight_recorders=[self.flight_recorder()],
            transparency=[self.transparency()],
            grants=[self.grants()],
            vitals_dirs=[vitals_dir],
            live_passes=[live_passes],
            log_public_key=self.log_signer.get_public_key_multikey(),
        )


def events(records):
    return [(r.source, r.event, r.status) for r in records]


def test_every_source_merges_into_one_checked_timeline(tmp_path):
    w = World(tmp_path)
    records = h.build_history(w.did, **w.everything())
    seen = events(records)
    assert seen.count(("audit-trail", "audit entry", "verified")) == 2
    assert seen.count(("flight-recorder", "tool call logged", "unsigned")) == 2
    assert seen.count(("transparency", "action logged", "verified")) == 2
    assert ("grant", "grant received", "verified") in seen
    assert ("grant", "grant issued", "verified") in seen
    assert ("revocation", "revocation seen", "unsigned") in seen
    assert seen.count(("lineage", "session opened", "verified")) >= 2
    assert ("lineage", "equivocation proven", "verified") in seen
    assert ("livePass", "live pass issued", "verified") in seen
    assert not [r for r in records if r.status == h.FAILED]
    # Other agents' records are left out.
    text = json.dumps(h.history_json(w.did, records))
    assert w.boss_did not in [r.summary for r in records if r.source == "audit-trail"]
    assert "ledger" not in text and "audit" not in [r.summary for r in records]
    # Arguments never reach the timeline.
    assert "hunter2" not in text and "secret-repo" not in text
    # Ordered by time, undated records last.
    times = [r.time for r in records if r.time]
    assert times == sorted(times)
    dated = [r.time is not None for r in records]
    assert dated == sorted(dated, reverse=True)


def test_an_edited_audit_entry_and_everything_after_it_fail(tmp_path):
    w = World(tmp_path)
    path = w.audit_trail()
    lines = open(path).read().splitlines()
    entry = json.loads(lines[0])
    entry["decision"] = "deny"
    lines[0] = json.dumps(entry)
    open(path, "w").write("\n".join(lines) + "\n")
    records = h.build_history(w.did, audit_trails=[path])
    assert [(r.status, r.reason) for r in records] == [
        (h.FAILED, "hash_mismatch"),
        (h.FAILED, "after_broken_link"),
    ]


def test_a_deleted_middle_entry_breaks_the_chain(tmp_path):
    w = World(tmp_path)
    path = w.audit_trail()
    lines = open(path).read().splitlines()
    del lines[1]
    open(path, "w").write("\n".join(lines) + "\n")
    records = h.build_history(w.did, audit_trails=[path])
    assert (records[0].status, records[0].reason) == (h.UNVERIFIABLE, "no_signed_head")
    assert (records[1].status, records[1].reason) == (h.FAILED, "sequence_broken")


def test_an_unreadable_line_is_shown_not_dropped(tmp_path):
    w = World(tmp_path)
    path = w.audit_trail()
    with open(path, "a") as f:
        f.write('{"seq": 3, "garbage": true}\n')
    records = h.build_history(w.did, audit_trails=[path])
    assert ("audit-trail", "unreadable entry", h.FAILED) in events(records)


def test_a_forged_grant_fails_and_an_unknown_signer_is_unverifiable(tmp_path):
    w = World(tmp_path)
    folder = w.grants()
    received = json.loads(open(os.path.join(folder, "received.json")).read())
    received["credentialSubject"]["intent"]["action"] = "delete"
    open(os.path.join(folder, "received.json"), "w").write(json.dumps(received))
    web_did, web_signer = identity("boss.example.com")
    web_grant = web_signer.sign(
        {"action": "read", "target": "t", "resource": "r", "delegatee": w.did}
    )
    open(os.path.join(folder, "web.json"), "w").write(json.dumps(web_grant))
    records = h.build_history(w.did, grants=[folder], keys=w.keys())
    by_status = {(r.event, r.status, r.reason) for r in records}
    assert ("grant received", h.FAILED, "signature_invalid") in by_status
    assert ("grant received", h.UNVERIFIABLE, "issuer_not_given") in by_status
    assert ("grant issued", h.VERIFIED, None) in by_status
    # With the did:web issuer's key it verifies.
    keyed = h.build_history(
        w.did,
        grants=[folder],
        keys=dict(w.keys(), **{web_did: web_signer.get_public_key_multikey()}),
    )
    assert ("grant received", h.VERIFIED, None) in {(r.event, r.status, r.reason) for r in keyed}


def test_a_grant_signed_by_another_key_fails(tmp_path):
    w = World(tmp_path)
    folder = tmp_path / "g"
    folder.mkdir()
    impostor = w.helper.sign({"action": "read", "target": "t", "resource": "r", "delegatee": w.did})
    impostor["issuer"] = w.boss_did  # claims the boss issued it
    (folder / "impostor.json").write_text(json.dumps(impostor))
    (record,) = h.build_history(w.did, grants=[str(folder)])
    assert (record.status, record.reason) == (h.FAILED, "proof_not_by_signer")


def test_transparency_receipts_are_checked(tmp_path):
    w = World(tmp_path)
    path = w.transparency()
    receipts = [json.loads(line) for line in open(path)]
    # A receipt that claims another index, and one under a forged tree head.
    receipts[0]["index"] = 1
    forged_log = TransparencyLog()
    forged_log.append(receipts[1]["entry"])
    receipts[1]["sth"] = sign_tree_head(w.helper, forged_log, log_id=w.log_did)
    receipts[1]["index"] = 0
    receipts[1]["proof"] = forged_log.inclusion_proof(0)
    with open(path, "w") as f:
        for r in receipts:
            f.write(json.dumps(r) + "\n")
    records = h.build_history(
        w.did, transparency=[path], log_public_key=w.log_signer.get_public_key_multikey()
    )
    assert [(r.status, r.reason) for r in records] == [
        (h.FAILED, "inclusion_failed"),
        (h.FAILED, "invalid_signed_tree_head"),
    ]
    # Without the log's key the forged head cannot be told apart: unverifiable.
    unkeyed = h.build_history(w.did, transparency=[path])
    assert unkeyed[1].status == h.UNVERIFIABLE and unkeyed[1].reason == "no_log_key"


def test_a_tampered_live_pass_and_a_journal_opening_fail(tmp_path):
    w = World(tmp_path)
    vitals_dir, live_passes = w.vitals_dir()
    live_pass = json.loads(open(live_passes).read())[0]
    live_pass["credentialSubject"]["initialTrust"] = 0.5
    open(live_passes, "w").write(json.dumps([live_pass]))
    journal = os.path.join(vitals_dir, "lineage.jsonl")
    lines = open(journal).read().splitlines()
    for n, line in enumerate(lines):
        entry = json.loads(line)
        if entry.get("op") in ("head", "succ") and entry["entry"].get("opening"):
            opening = json.loads(entry["entry"]["opening"])
            opening["behavioralDigest"] = {"apiCalls": 999}
            entry["entry"]["opening"] = json.dumps(opening)
            lines[n] = json.dumps(entry)
            break
    open(journal, "w").write("\n".join(lines) + "\n")
    records = h.build_history(
        w.did, vitals_dirs=[vitals_dir], live_passes=[live_passes], keys=w.keys()
    )
    failed = {(r.source, r.reason) for r in records if r.status == h.FAILED}
    assert ("livePass", "live_pass_signature_invalid") in failed
    assert ("lineage", "signature_invalid") in failed


def test_an_equivocation_proof_for_another_key_fails(tmp_path):
    w = World(tmp_path)
    vitals_dir, _ = w.vitals_dir()
    journal = os.path.join(vitals_dir, "lineage.jsonl")
    lines = open(journal).read().splitlines()
    for n, line in enumerate(lines):
        entry = json.loads(line)
        if entry.get("op") == "freeze":
            # Point the freeze at another agent: its key never signed these openings.
            entry["did"] = w.helper_did
            for proof in entry["entry"]["keys"].values():
                proof["agent"] = w.helper_did
            lines[n] = json.dumps(entry)
    open(journal, "w").write("\n".join(lines) + "\n")
    records = h.build_history(w.helper_did, vitals_dirs=[vitals_dir])
    (record,) = [r for r in records if r.event == "equivocation proven"]
    assert record.status == h.FAILED


def test_a_line_that_names_a_member_twice_is_unreadable(tmp_path):
    """Readers differ on which copy of a repeated name wins, so history reads
    such a line as not JSON, as the core and every SDK do. The copy given
    first is the one Python's own reader would drop."""
    w = World(tmp_path)
    path = w.audit_trail()
    with open(path) as f:
        lines = f.read().splitlines()
    first = json.loads(lines[0])
    assert "action" in first
    lines[0] = '{"action": "forged", ' + lines[0].lstrip()[1:]
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    records = h.build_history(w.did, audit_trails=[path])
    assert ("audit-trail", "unreadable entry", h.FAILED) in events(records)
    assert "forged" not in json.dumps([r.to_dict() for r in records])


def test_nan_in_a_revocation_list_is_unreadable(tmp_path):
    w = World(tmp_path)
    folder = tmp_path / "vitals"
    folder.mkdir()
    (folder / "revocations.json").write_text('{"revocations": [], "count": NaN}')
    records = h.build_history(w.did, vitals_dirs=[str(folder)])
    assert [r.reason for r in records] == ["file_malformed"]


def test_a_missing_source_is_one_failed_record(tmp_path):
    w = World(tmp_path)
    records = h.build_history(w.did, audit_trails=[str(tmp_path / "nope.jsonl")])
    assert [(r.event, r.status, r.reason) for r in records] == [
        ("source not readable", h.FAILED, "source_unreadable")
    ]


def test_bad_input_is_refused():
    with pytest.raises(ValueError):
        h.build_history("not-a-did")
    with pytest.raises(ValueError):
        h.build_history("did:key:z6Mk", keys={"did:web:x": "not a key"})


def test_the_table_marks_failures(tmp_path):
    w = World(tmp_path)
    path = w.audit_trail()
    lines = open(path).read().splitlines()
    entry = json.loads(lines[0])
    entry["decision"] = "deny"
    lines[0] = json.dumps(entry)
    open(path, "w").write("\n".join(lines) + "\n")
    table = h.render_table(w.did, h.build_history(w.did, audit_trails=[path]))
    assert "FAILED (hash_mismatch)" in table
    assert "2 records: 0 verified, 2 failed" in table
    assert "No records found" in h.render_table(w.did, [])


# ---------------------------------------------------------------------------
# Verified means checked against a key the caller vouches for
# ---------------------------------------------------------------------------


def test_a_fabricated_audit_trail_is_not_verified(tmp_path):
    # Anyone can write a fresh, intact hash chain naming any agent.
    w = World(tmp_path)
    path = w.path("forged.jsonl")
    AuditTrail(path).append(
        action="transfer_funds", actor=w.did, resource="acct:attacker", decision="allow"
    )
    records = h.build_history(w.did, audit_trails=[path])
    assert [(r.status, r.reason) for r in records] == [(h.UNVERIFIABLE, "no_signed_head")]
    assert "1 records: 0 verified" in h.render_table(w.did, records)


def test_a_signed_head_verifies_the_entries_it_covers(tmp_path):
    w = World(tmp_path)
    path = w.audit_trail()
    head = w.audit_head(path)
    key = w.boss.get_public_key_multikey()
    records = h.build_history(w.did, audit_trails=[path], audit_heads=[head], audit_head_key=key)
    assert [(r.status, r.reason) for r in records] == [(h.VERIFIED, None)] * 2
    # The head's signer is a did:key, but its key must still be given.
    unkeyed = h.build_history(w.did, audit_trails=[path], audit_heads=[head])
    assert {(r.status, r.reason) for r in unkeyed} == {(h.UNVERIFIABLE, "no_key_for_signed_head")}
    # A key in keys alone does not make its holder a head signer.
    via_keys = h.build_history(w.did, audit_trails=[path], audit_heads=[head], keys=w.keys())
    assert {r.reason for r in via_keys} == {"no_key_for_signed_head"}
    via_signers = h.build_history(
        w.did,
        audit_trails=[path],
        audit_heads=[head],
        keys=w.keys(),
        audit_head_signers=[w.boss_did],
    )
    assert {r.status for r in via_signers} == {h.VERIFIED}
    # An entry written after the head was signed is not covered by it.
    AuditTrail(path).append("late_call", actor=w.did, timestamp="2026-12-01T11:00:00Z")
    later = h.build_history(w.did, audit_trails=[path], audit_heads=[head], audit_head_key=key)
    assert (later[-1].status, later[-1].reason) == (h.UNVERIFIABLE, "after_signed_head")


def test_a_head_from_another_key_or_a_cut_trail_fails(tmp_path):
    w = World(tmp_path)
    path = w.audit_trail()
    head = w.audit_head(path)
    wrong = h.build_history(
        w.did,
        audit_trails=[path],
        audit_heads=[head],
        audit_head_key=w.helper.get_public_key_multikey(),
    )
    assert {(r.status, r.reason) for r in wrong} == {(h.FAILED, "signed_head_invalid")}
    # Rewrite the whole trail as a fresh chain: the head no longer matches.
    os.remove(path)
    AuditTrail(path).append("tool_call", actor=w.did, timestamp="2026-12-01T10:00:00Z")
    rewritten = h.build_history(
        w.did,
        audit_trails=[path],
        audit_heads=[head],
        audit_head_key=w.boss.get_public_key_multikey(),
    )
    assert {r.status for r in rewritten} == {h.FAILED}
    assert {r.reason for r in rewritten} <= {"truncated", "head_mismatch", "head_chain_broken"}
    with pytest.raises(ValueError):
        h.build_history(w.did, audit_heads=[head])


def _four_entry_trail(w, path):
    trail = AuditTrail(path)
    for n, resource in enumerate(("cal:alice", "cal:bob", "mail:bob", "t:9")):
        trail.append(
            "tool_call", actor=w.did, resource=resource, timestamp=f"2026-12-01T10:0{n}:00Z"
        )
    return path


def _forged_chain(w, path, actions):
    trail = AuditTrail(path)
    for n, action in enumerate(actions):
        trail.append(action, actor=w.did, resource="x", timestamp=f"2026-12-01T10:0{n}:00Z")
    return open(path).read().splitlines()


def test_a_replaced_prefix_fails_the_whole_signed_range(tmp_path):
    # The attacker writes a fresh two-entry chain and keeps the genuine last
    # two entries, so the last entry still hashes to the signed head.
    w = World(tmp_path)
    real = open(_four_entry_trail(w, w.path("real.jsonl"))).read().splitlines()
    head = w.audit_head(w.path("real.jsonl"))
    forged = _forged_chain(w, w.path("prefix.jsonl"), ["transfer_funds", "delete_backup"])
    path = w.path("prefix.jsonl")
    open(path, "w").write("\n".join(forged + real[2:]) + "\n")
    records = h.build_history(
        w.did,
        audit_trails=[path],
        audit_heads=[head],
        audit_head_key=w.boss.get_public_key_multikey(),
    )
    assert [(r.status, r.reason) for r in records] == [(h.FAILED, "head_chain_broken")] * 4


def test_a_replaced_tail_fails_the_whole_signed_range(tmp_path):
    # The attacker keeps the genuine first two entries and chains new ones on.
    w = World(tmp_path)
    path = _four_entry_trail(w, w.path("real.jsonl"))
    head = w.audit_head(path)
    lines = open(path).read().splitlines()
    open(path, "w").write("\n".join(lines[:2]) + "\n")
    trail = AuditTrail(path)
    trail.append("transfer_funds", actor=w.did, resource="x", timestamp="2026-12-01T10:02:00Z")
    trail.append("delete_backup", actor=w.did, resource="x", timestamp="2026-12-01T10:03:00Z")
    records = h.build_history(
        w.did,
        audit_trails=[path],
        audit_heads=[head],
        audit_head_key=w.boss.get_public_key_multikey(),
    )
    assert {r.status for r in records} == {h.FAILED}
    assert len(records) == 4


def test_an_agent_cannot_vouch_for_its_own_trail(tmp_path):
    w = World(tmp_path)
    path = w.path("self.jsonl")
    trail = AuditTrail(path)
    trail.append("nothing_to_see", actor=w.did, resource="r")
    head = signed_head(trail, w.agent)
    agent_key = w.agent.get_public_key_multikey()
    for options in (
        dict(keys={w.did: agent_key}, audit_head_signers=[w.did]),
        dict(audit_head_key=agent_key),
    ):
        (record,) = h.build_history(w.did, audit_trails=[path], audit_heads=[head], **options)
        assert (record.status, record.reason) == (h.UNVERIFIABLE, "head_signed_by_agent")


def test_a_logged_entry_from_an_arbitrary_did_key_is_not_verified(tmp_path):
    from vouch.crypto import data_integrity

    w = World(tmp_path)
    attacker_did, attacker = identity()
    credential = attacker.sign({"action": "wire_transfer", "target": "bank", "resource": "a"})
    credential.pop("proof")
    credential["credentialSubject"] = dict(credential["credentialSubject"], id=w.did)
    credential["proof"] = data_integrity.build_proof(
        credential, attacker._credential_signer(), attacker.verification_method_id()
    )
    log = TransparencyLog()
    index = log.append(credential)
    sth = sign_tree_head(w.log_signer, log, log_id=w.log_did)
    path = w.path("tl.jsonl")
    with open(path, "w") as f:
        f.write(
            json.dumps(
                {
                    "entry": credential,
                    "index": index,
                    "proof": log.inclusion_proof(index),
                    "sth": sth,
                }
            )
            + "\n"
        )
    log_key = w.log_signer.get_public_key_multikey()
    (record,) = h.build_history(w.did, transparency=[path], log_public_key=log_key)
    assert (record.status, record.reason) == (h.UNVERIFIABLE, "issuer_not_given")
    (keyed,) = h.build_history(
        w.did,
        transparency=[path],
        log_public_key=log_key,
        keys={attacker_did: attacker.get_public_key_multikey()},
    )
    assert keyed.status == h.VERIFIED


def test_a_live_pass_from_a_vitals_nobody_named_is_not_verified(tmp_path):
    from vouch.credential import build_live_pass

    w = World(tmp_path)
    rogue_did, rogue = identity()
    live_pass = build_live_pass(
        w.did,
        [rogue_did],
        decay_lambda=0.01,
        initial_trust=0.9,
        max_ttl_seconds=600,
        scope=["payments:*"],
    )
    path = w.path("rogue-live-passes.json")
    with open(path, "w") as f:
        json.dump([sign_live_pass(live_pass, rogue)], f)
    (record,) = h.build_history(w.did, live_passes=[path])
    assert (record.status, record.reason) == (h.UNVERIFIABLE, "vitals_not_given")
    (keyed,) = h.build_history(
        w.did, live_passes=[path], keys={rogue_did: rogue.get_public_key_multikey()}
    )
    assert keyed.status == h.VERIFIED


def test_a_grant_from_an_arbitrary_did_key_is_not_verified(tmp_path):
    w = World(tmp_path)
    folder = tmp_path / "g"
    folder.mkdir()
    stranger_did, stranger = identity()
    grant = stranger.sign({"action": "pay", "target": "bank", "resource": "*", "delegatee": w.did})
    (folder / "stranger.json").write_text(json.dumps(grant))
    (record,) = h.build_history(w.did, grants=[str(folder)])
    assert (record.status, record.reason) == (h.UNVERIFIABLE, "issuer_not_given")


# ---------------------------------------------------------------------------
# vouch history
# ---------------------------------------------------------------------------


def run_cli(argv, capsys):
    from vouch.cli import main

    code = main(argv)
    return code, capsys.readouterr()


def test_the_command_prints_a_table_and_json(tmp_path, capsys):
    w = World(tmp_path)
    sources = w.everything()
    argv = [
        "history",
        w.did,
        "--audit-trail",
        sources["audit_trails"][0],
        "--audit-head",
        sources["audit_heads"][0],
        "--audit-head-key",
        sources["audit_head_key"],
        "--key",
        f"{w.boss_did}={w.boss.get_public_key_multikey()}",
        "--key",
        f"{w.vitals_did}={w.vitals_signer.get_public_key_multikey()}",
        "--flight-recorder",
        sources["flight_recorders"][0],
        "--transparency",
        sources["transparency"][0],
        "--grants",
        sources["grants"][0],
        "--vitals-dir",
        sources["vitals_dirs"][0],
        "--live-passes",
        sources["live_passes"][0],
        "--log-key",
        sources["log_public_key"],
    ]
    # The two heads are signed with Ed25519 alone, as 5.0.0 signs them. They
    # verify only when you say so.
    code, out = run_cli(argv + ["--json"], capsys)
    assert code == 0 and json.loads(out.out)["counts"]["verified"] < 8
    argv.append("--no-require-post-quantum")
    code, out = run_cli(argv, capsys)
    assert code == 0, out.err
    assert f"History of {w.did}" in out.out and "equivocation proven" in out.out
    code, out = run_cli(argv + ["--json"], capsys)
    data = json.loads(out.out)
    assert code == 0 and data["did"] == w.did and data["counts"]["failed"] == 0
    assert data["counts"]["verified"] >= 8


def test_the_command_exits_1_on_a_failed_record(tmp_path, capsys):
    w = World(tmp_path)
    path = w.audit_trail()
    lines = open(path).read().splitlines()
    entry = json.loads(lines[0])
    entry["action"] = "nothing_to_see"
    lines[0] = json.dumps(entry)
    open(path, "w").write("\n".join(lines) + "\n")
    code, out = run_cli(["history", w.did, "--audit-trail", path], capsys)
    assert code == 1 and "FAILED" in out.out


def test_the_command_refuses_bad_input(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr("vouch.keys.KEYS_DIR", str(tmp_path / ".vouch" / "keys"))
    monkeypatch.chdir(tmp_path)  # no guard's audit trail here to read by default
    code, out = run_cli(["history", "did:key:z6Mkx"], capsys)
    assert code == 2 and "name at least one source" in out.err
    code, out = run_cli(["history", "did:key:z6Mkx", "--key", "nokey", "--grants", "."], capsys)
    assert code == 2
    code, out = run_cli(["history", "not-a-did", "--grants", str(tmp_path)], capsys)
    assert code == 2


def test_the_command_takes_audit_head_signers(tmp_path, capsys):
    w = World(tmp_path)
    path = w.audit_trail()
    head = w.audit_head(path)
    base = ["history", w.did, "--audit-trail", path, "--audit-head", head, "--json"]
    boss_key = f"{w.boss_did}={w.boss.get_public_key_multikey()}"
    code, out = run_cli(base + ["--key", boss_key], capsys)
    assert json.loads(out.out)["counts"]["verified"] == 0
    named = base + ["--key", boss_key, "--audit-head-signer", w.boss_did]
    code, out = run_cli(named, capsys)
    assert json.loads(out.out)["counts"]["verified"] == 0
    code, out = run_cli(named + ["--no-require-post-quantum"], capsys)
    assert code == 0 and json.loads(out.out)["counts"]["verified"] == 2


def test_a_logged_entry_with_no_signature_is_not_verified(tmp_path):
    # A log takes whatever is submitted; inclusion says nothing about authorship.
    w = World(tmp_path)
    unsigned = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential"],
        "issuer": w.did,
        "validFrom": "2026-12-01T00:00:00Z",
        "credentialSubject": {"id": w.did, "intent": {"action": "wire_transfer"}},
    }
    third_party = dict(unsigned, issuer="did:web:someone.example")
    log = TransparencyLog()
    indexes = [log.append(unsigned), log.append(third_party)]
    sth = sign_tree_head(w.log_signer, log, log_id=w.log_did)
    path = w.path("unsigned-tl.jsonl")
    with open(path, "w") as f:
        for entry, index in zip((unsigned, third_party), indexes):
            receipt = {"entry": entry, "index": index, "proof": log.inclusion_proof(index)}
            f.write(json.dumps(dict(receipt, sth=sth)) + "\n")
    records = h.build_history(
        w.did, transparency=[path], log_public_key=w.log_signer.get_public_key_multikey()
    )
    assert [(r.status, r.reason) for r in records] == [(h.UNVERIFIABLE, "entry_not_signed")] * 2


# ---------------------------------------------------------------------------
# Post-quantum proof sets: history checks them only with the signer's
# ML-DSA-44 key, and with that key a record cut down to Ed25519 fails.
# ---------------------------------------------------------------------------


def _pq_grants(tmp_path):
    from vouch import Signer, generate_identity

    k = generate_identity(post_quantum=True)
    signer = Signer.from_keypair(k)
    other = generate_identity()
    grant = signer.sign_post_quantum(
        {"action": "read", "target": "t", "resource": "reports", "delegatee": other.did},
        valid_seconds=3600,
    )
    broken = json.loads(json.dumps(grant))
    for p in broken["proof"]:
        if p["cryptosuite"] != "eddsa-jcs-2022":
            p["proofValue"] = p["proofValue"][:-8] + "AAAAAAAA"
    cut = json.loads(json.dumps(grant))
    cut["proof"] = next(p for p in grant["proof"] if p["cryptosuite"] == "eddsa-jcs-2022")
    plain = signer.sign(
        {"action": "read", "target": "t", "resource": "reports", "delegatee": other.did}
    )
    paths = {}
    for name, doc in (("good", grant), ("broken", broken), ("cut", cut), ("plain", plain)):
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(doc))
        paths[name] = str(path)
    return k.did, signer.public_key_mldsa_multikey(), paths


def test_without_the_mldsa44_key_history_cannot_tell_a_proof_was_cut(tmp_path):
    did, _, paths = _pq_grants(tmp_path)
    seen = {
        n: [(r.status, r.reason) for r in h.build_history(did, grants=[p])]
        for n, p in paths.items()
    }
    assert seen["good"] == [(h.UNVERIFIABLE, "post_quantum_proof_not_checked")]
    assert seen["broken"] == [(h.UNVERIFIABLE, "post_quantum_proof_not_checked")]
    # The documented limit: a proof set cut down to its Ed25519 proof reads
    # as a plain signed grant.
    assert seen["cut"] == [(h.VERIFIED, None)]


def test_with_the_mldsa44_key_history_checks_the_whole_proof_set(tmp_path):
    did, ml_key, paths = _pq_grants(tmp_path)
    seen = {
        n: [
            (r.status, r.reason) for r in h.build_history(did, grants=[p], mldsa_keys={did: ml_key})
        ]
        for n, p in paths.items()
    }
    assert seen["good"] == [(h.VERIFIED, None)]
    assert seen["broken"] == [(h.FAILED, "signature_invalid")]
    assert seen["cut"] == [(h.FAILED, "post_quantum_proof_missing")]
    assert seen["plain"] == [(h.FAILED, "post_quantum_proof_missing")]


def test_with_another_mldsa44_key_the_proof_set_fails(tmp_path):
    from vouch.crypto import multikey
    from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair

    did, _, paths = _pq_grants(tmp_path)
    wrong = multikey.encode_mldsa_public(generate_mldsa_keypair()[0])
    records = h.build_history(did, grants=[paths["good"]], mldsa_keys={did: wrong})
    assert [(r.status, r.reason) for r in records] == [(h.FAILED, "signature_invalid")]


def test_the_command_takes_an_mldsa44_key(tmp_path, capsys):
    did, ml_key, paths = _pq_grants(tmp_path)
    ml = ["--key", f"{did}=mldsa:{ml_key}"]
    code, out = run_cli(["history", did, "--grants", paths["good"], "--json", *ml], capsys)
    assert code == 0, out.err
    assert json.loads(out.out)["counts"]["verified"] == 1
    code, out = run_cli(["history", did, "--grants", paths["cut"], "--json", *ml], capsys)
    assert code == 1 and json.loads(out.out)["counts"]["failed"] == 1
    code, out = run_cli(["history", did, "--grants", paths["cut"], "--json"], capsys)
    assert code == 0 and json.loads(out.out)["counts"]["verified"] == 1
    # An Ed25519 key is not an ML-DSA key, and the reverse.
    from vouch import generate_identity

    ed = generate_identity()
    ed_multikey = ed.did[len("did:key:") :]
    code, out = run_cli(
        ["history", did, "--grants", paths["good"], "--key", f"{did}=mldsa:{ed_multikey}"],
        capsys,
    )
    assert code == 2 and "is not an ML-DSA Multikey" in out.err
    code, out = run_cli(
        ["history", did, "--grants", paths["good"], "--key", f"{did}={ml_key}"], capsys
    )
    assert code == 2


def test_a_three_proof_set_is_checked_on_its_ed25519_and_mldsa44_proofs(tmp_path):
    """With an SLH-DSA proof in the set too, the ML-DSA-44 key still checks the
    Ed25519 and ML-DSA-44 proofs: a broken one fails, and when both hold the
    record stays unchecked, since the SLH-DSA proof is not checked."""
    from vouch import Signer, generate_identity
    from vouch.crypto import data_integrity_hybrid as hy

    k = generate_identity()
    ml_pub, ml_sec = hy.generate_mldsa_keypair()
    signer = Signer(
        private_key=k.private_key_jwk,
        did=k.did,
        mldsa_keypair=(ml_pub, ml_sec),
        slhdsa128_keypair=hy.generate_slhdsa128_keypair(),
    )
    intent = {"action": "read", "target": "t", "resource": "reports"}
    intent["delegatee"] = generate_identity().did
    grant = signer.sign_post_quantum(
        intent, valid_seconds=3600, post_quantum_suites=["mldsa44-jcs-2024", "slhdsa128-jcs-2024"]
    )
    assert [p["cryptosuite"] for p in grant["proof"]] == [
        "eddsa-jcs-2022",
        "mldsa44-jcs-2024",
        "slhdsa128-jcs-2024",
    ]
    broken = json.loads(json.dumps(grant))
    broken["proof"][1]["proofValue"] = broken["proof"][1]["proofValue"][:-8] + "AAAAAAAA"
    no_ml = json.loads(json.dumps(grant))
    del no_ml["proof"][1]
    ml_key = signer.public_key_mldsa_multikey()
    seen = {}
    for name, doc in (("good", grant), ("broken", broken), ("no_ml", no_ml)):
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(doc))
        with_key = h.build_history(k.did, grants=[str(path)], mldsa_keys={k.did: ml_key})
        seen[name] = [(r.status, r.reason) for r in with_key]
    assert seen["good"] == [(h.UNVERIFIABLE, "post_quantum_proof_not_checked")]
    assert seen["broken"] == [(h.FAILED, "signature_invalid")]
    assert seen["no_ml"] == [(h.FAILED, "post_quantum_proof_missing")]
