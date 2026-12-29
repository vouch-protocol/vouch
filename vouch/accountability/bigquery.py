"""
Export an audit trail as rows BigQuery can load.

BigQuery loads newline-delimited JSON (one JSON object per line) with a
schema file. :func:`export_for_bigquery` writes both from an audit trail
(``vouch-audit.jsonl``, or the trail a Gemini Robotics guard keeps), after
checking its hash chain. A trail whose chain is broken is refused, so a row
in BigQuery is always one that was in an unbroken trail. Load them with::

    bq load --source_format=NEWLINE_DELIMITED_JSON mydataset.robot_actions \\
        robot-actions.ndjson robot-actions.schema.json

Each row keeps the trail's own field names. ``metadata`` is the entry's
metadata as JSON text (read it in SQL with ``PARSE_JSON(metadata)``), and
``prev_hash`` and ``entry_hash`` let anyone check the chain again from the
table. No BigQuery library is needed.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Sequence, Tuple

from vouch.accountability.audit_trail import AuditEntry, load_trail

__all__ = ["BIGQUERY_SCHEMA", "bigquery_rows", "export_for_bigquery"]

#: The BigQuery table schema for the rows (a ``bq load`` schema file).
BIGQUERY_SCHEMA: List[Dict[str, str]] = [
    {"name": "seq", "type": "INTEGER", "mode": "REQUIRED"},
    {"name": "timestamp", "type": "TIMESTAMP", "mode": "REQUIRED"},
    {"name": "action", "type": "STRING", "mode": "REQUIRED"},
    {"name": "actor", "type": "STRING", "mode": "NULLABLE"},
    {"name": "resource", "type": "STRING", "mode": "NULLABLE"},
    {"name": "decision", "type": "STRING", "mode": "NULLABLE"},
    {"name": "metadata", "type": "STRING", "mode": "NULLABLE"},
    {"name": "prev_hash", "type": "STRING", "mode": "REQUIRED"},
    {"name": "entry_hash", "type": "STRING", "mode": "REQUIRED"},
]


def bigquery_rows(entries: Sequence[AuditEntry]) -> List[Dict[str, Any]]:
    """One row per entry, in the shape of :data:`BIGQUERY_SCHEMA`."""
    rows = []
    for e in entries:
        rows.append(
            {
                "seq": e.seq,
                "timestamp": e.timestamp,
                "action": e.action,
                "actor": e.actor,
                "resource": e.resource,
                "decision": e.decision,
                "metadata": None
                if e.metadata is None
                else json.dumps(e.metadata, sort_keys=True, separators=(",", ":")),
                "prev_hash": e.prev_hash,
                "entry_hash": e.entry_hash,
            }
        )
    return rows


def export_for_bigquery(trail_path: str, out: str) -> Tuple[str, str, int]:
    """Write ``<out>.ndjson`` and ``<out>.schema.json`` from the trail at ``trail_path``.

    The trail is read and its hash chain checked first: a broken chain
    raises ValueError and nothing is written.

    Returns:
        (rows file, schema file, number of rows).
    """
    trail = load_trail(trail_path)
    ok, broken_at = trail.verify()
    if not ok:
        raise ValueError(f"the audit trail's hash chain is broken at entry {broken_at}")
    rows = bigquery_rows(trail.entries)
    rows_path = f"{out}.ndjson"
    schema_path = f"{out}.schema.json"
    folder = os.path.dirname(os.path.abspath(rows_path))
    os.makedirs(folder, exist_ok=True)
    with open(rows_path, "w", encoding="utf-8", newline="\n") as f:
        for row in rows:
            f.write(json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False))
            f.write("\n")
    with open(schema_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(BIGQUERY_SCHEMA, f, indent=2)
        f.write("\n")
    return rows_path, schema_path, len(rows)
