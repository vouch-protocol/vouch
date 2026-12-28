#!/usr/bin/env python3
"""An MCP server over SQLite, guarded by Vouch Protocol.

The same one-line integration as ``examples/mcp_server``, on a resource that is
not a file path. Here the policy unit is a **table name**, so rules can say
``public.*`` and mean it.

Each tool puts every one of its arguments into its resource, so a credential
signed for one call covers that call and no other:

    read_table(table)                          "{table}"
    find_rows(table, column, value)            "{table}/{column}/{value}"
    update_row(table, row_id, column, value)   "{table}/{row_id}/{column}/{value}"
    delete_row(table, row_id)                  "{table}/{row_id}"

The policy lets the agent call ``read_table`` and ``find_rows`` on the
``public.*`` tables. It leaves ``update_row`` and ``delete_row`` out on
purpose, so the agent can read the data and cannot change it.

The policy decides which tables a call may reach. The code here decides what
the SQL does: each tool checks the table, and any column it names, against the
database itself and quotes them. A value goes in as a bound parameter, and it
is compared and stored as the same text the policy saw. Two different jobs,
and both are done.

Run:
    VOUCH_POLICY=examples/mcp_server_sqlite/vouch-policy.json \\
    python3 examples/mcp_server_sqlite/server.py
"""

from __future__ import annotations

import sqlite3
import threading
from typing import Any, Dict, List, Sequence

from vouch.guard.mcp import FastMCP  # the one line that guards everything below

try:
    from mcp.server.mcpserver.exceptions import ToolError  # mcp 2.x
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp.exceptions import ToolError  # type: ignore[no-redef]

#: The most rows one call returns.
MAX_ROWS = 100

mcp = FastMCP("sqlite")

_db = sqlite3.connect(":memory:", check_same_thread=False)
_db.row_factory = sqlite3.Row
_lock = threading.Lock()  # the SDK may run tools on several threads at once
_db.executescript(
    """
    CREATE TABLE "public.customers" (id INTEGER PRIMARY KEY, name TEXT);
    CREATE TABLE "internal.salaries" (id INTEGER PRIMARY KEY, amount INTEGER);
    INSERT INTO "public.customers" VALUES (1, 'Ada'), (2, 'Grace');
    INSERT INTO "internal.salaries" VALUES (1, 120000), (2, 130000);
    """
)


def _quoted(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _table(table: str) -> str:
    """The table's name, quoted for SQL, once the database is known to have it."""
    tables = _db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    if table not in {row[0] for row in tables}:
        raise ToolError("There is no table by that name.")
    return _quoted(table)


def _column(table: str, column: str) -> str:
    """The column's name, quoted for SQL, once the table is known to have it.
    Call it after ``_table``."""
    columns = [row[0] for row in _db.execute("SELECT name FROM pragma_table_info(?)", (table,))]
    if column not in columns:
        raise ToolError(f"{table} has no column by that name. Its columns: {', '.join(columns)}.")
    return _quoted(column)


def _value(value: str) -> str:
    """The value, once it reads the same to the policy as it does here. The
    policy reads a resource as a path, so it drops a trailing ``/`` and reads
    ``//`` as ``/``."""
    if value.endswith("/") or "//" in value:
        raise ToolError("A value can't end in / or hold //.")
    return value


def _read(sql: str, values: Sequence[Any]) -> List[Dict[str, Any]]:
    return [dict(row) for row in _db.execute(sql, (*values, MAX_ROWS))]


@mcp.tool(resource="{table}")
def read_table(table: str) -> List[Dict[str, Any]]:
    """Read the rows of a table, at most 100.

    Args:
        table: The table to read, such as public.customers.
    """
    with _lock:
        return _read(f"SELECT * FROM {_table(table)} LIMIT ?", ())


@mcp.tool(resource="{table}/{column}/{value}")
def find_rows(table: str, column: str, value: str) -> List[Dict[str, Any]]:
    """Read the rows of a table where a column holds a value, at most 100.

    Args:
        table: The table to read, such as public.customers.
        column: The column to look in, such as name.
        value: The value to look for, such as Ada.
    """
    with _lock:
        quoted = _table(table)
        where = _column(table, column)
        # Exact text, so that 1.9999999999999999999 does not find id 2, and Ada
        # does not find ADA in a column that ignores case.
        sql = f"SELECT * FROM {quoted} WHERE CAST({where} AS TEXT) = ? COLLATE BINARY LIMIT ?"
        return _read(sql, (_value(value),))


@mcp.tool(resource="{table}/{row_id}/{column}/{value}")
def update_row(table: str, row_id: int, column: str, value: str) -> Dict[str, int]:
    """Set one column of one row. The example's policy does not allow it.

    Args:
        table: The table to change.
        row_id: The row's id.
        column: The column to set.
        value: The new value.
    """
    with _lock:
        quoted = _table(table)
        name = _column(table, column)
        with _db:  # commits, or rolls back on an error
            sql = f"UPDATE {quoted} SET {name} = ? WHERE rowid = ?"
            updated = _db.execute(sql, (_value(value), row_id)).rowcount
            # SQLite may store a value as a number, or the row may move to a new
            # id. Either way the row would not hold the text that was signed.
            sql = f"SELECT CAST({name} AS TEXT) FROM {quoted} WHERE rowid = ?"
            stored = _db.execute(sql, (row_id,)).fetchone()
            if updated and (stored is None or stored[0] != value):
                raise ToolError("The row would not hold exactly this value, so nothing changed.")
        return {"updated": updated}


@mcp.tool(resource="{table}/{row_id}")
def delete_row(table: str, row_id: int) -> Dict[str, int]:
    """Delete one row. The example's policy does not allow it.

    Args:
        table: The table to change.
        row_id: The row's id.
    """
    with _lock:
        quoted = _table(table)
        with _db:  # commits, or rolls back on an error
            deleted = _db.execute(f"DELETE FROM {quoted} WHERE rowid = ?", (row_id,)).rowcount
        return {"deleted": deleted}


if __name__ == "__main__":
    mcp.run()
