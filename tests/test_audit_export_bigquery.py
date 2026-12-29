"""`vouch audit export --format bigquery`: rows BigQuery can load, from a checked trail."""

from __future__ import annotations

import json

import pytest

from vouch.accountability.audit_trail import AuditTrail
from vouch.accountability.bigquery import BIGQUERY_SCHEMA, export_for_bigquery
from vouch.cli import main


def _trail(path):
    trail = AuditTrail(str(path))
    trail.append(
        "move_arm",
        actor="did:key:z6MkRobot",
        resource="robot/arm",
        decision="allowed",
        metadata={"callId": "c1", "arguments": '{"x":0.2}'},
    )
    trail.append("grip", actor="did:key:z6MkRobot", decision="refused", metadata={"why": "no"})
    return trail


def test_rows_and_schema_match_and_keep_the_chain(tmp_path):
    trail = _trail(tmp_path / "audit.jsonl")
    rows_path, schema_path, count = export_for_bigquery(
        str(tmp_path / "audit.jsonl"), str(tmp_path / "out" / "actions")
    )
    assert count == 2
    rows = [json.loads(line) for line in open(rows_path, encoding="utf-8")]
    schema = json.load(open(schema_path, encoding="utf-8"))
    assert schema == BIGQUERY_SCHEMA
    names = [c["name"] for c in schema]
    for row in rows:
        assert sorted(row) == sorted(names)
        for column in schema:
            if column["mode"] == "REQUIRED":
                assert row[column["name"]] is not None
    assert rows[0]["entry_hash"] == trail.entries[0].entry_hash
    assert rows[1]["prev_hash"] == rows[0]["entry_hash"]
    assert json.loads(rows[0]["metadata"]) == {"callId": "c1", "arguments": '{"x":0.2}'}
    assert rows[1]["resource"] is None


def test_a_broken_chain_is_refused_and_nothing_is_written(tmp_path):
    path = tmp_path / "audit.jsonl"
    _trail(path)
    lines = path.read_text(encoding="utf-8").splitlines()
    first = json.loads(lines[0])
    first["decision"] = "refused"
    lines[0] = json.dumps(first, sort_keys=True, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(ValueError):
        export_for_bigquery(str(path), str(tmp_path / "actions"))
    assert not (tmp_path / "actions.ndjson").exists()
    assert not (tmp_path / "actions.schema.json").exists()


def test_the_command_writes_both_files_and_prints_the_bq_line(tmp_path, capsys):
    _trail(tmp_path / "audit.jsonl")
    out = str(tmp_path / "robot-actions")
    code = main(
        ["audit", "export", str(tmp_path / "audit.jsonl"), "--format", "bigquery", "--out", out]
    )
    printed = capsys.readouterr().out
    assert code == 0
    assert "Wrote 2 rows" in printed
    assert "bq load --source_format=NEWLINE_DELIMITED_JSON DATASET.TABLE" in printed
    assert (tmp_path / "robot-actions.ndjson").exists()
    assert (tmp_path / "robot-actions.schema.json").exists()


def test_the_command_refuses_a_missing_or_broken_trail(tmp_path, capsys):
    code = main(["audit", "export", str(tmp_path / "nope.jsonl"), "--format", "bigquery"])
    assert code == 1
    assert "Error:" in capsys.readouterr().err
    (tmp_path / "bad.jsonl").write_text("not json\n", encoding="utf-8")
    assert (
        main(
            [
                "audit",
                "export",
                str(tmp_path / "bad.jsonl"),
                "--format",
                "bigquery",
                "--out",
                str(tmp_path / "x"),
            ]
        )
        == 1
    )
    assert main(["audit"]) == 2
