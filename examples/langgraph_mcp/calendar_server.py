#!/usr/bin/env python3
"""A calendar MCP server that checks a Vouch Protocol credential on every call.

It has two tools, read_events and add_event. Each one is registered with
``gate.tool(...)`` in place of ``mcp.tool()``, so no call runs until the
credential that came with it checks out (see server_checks.py). Every ALLOW and
DENY goes to the log file the settings name.

Run it the way an MCP client does, over stdio, with the folder setup_demo.py
made:

    python calendar_server.py PATH
"""

import json
import os
import sys
from pathlib import Path
from typing import Literal


def load_env_file(path: Path) -> None:
    """Put the KEY=VALUE lines of an env file into this process's environment."""
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            os.environ[key.strip()] = value.strip()


if len(sys.argv) != 2:
    sys.exit("usage: calendar_server.py PATH  (the folder setup_demo.py made)")
# The settings come first, before Vouch Protocol is imported, so that HOME
# (where it keeps its files) points inside the demo folder.
load_env_file(Path(sys.argv[1]).resolve() / "server" / "server.env")

from mcp.server.fastmcp import Context, FastMCP  # noqa: E402
from server_checks import CallGate  # noqa: E402

mcp = FastMCP("calendar")
gate = CallGate.from_env()
DATA = Path(os.environ["CALENDAR_DATA"])


@gate.tool(mcp, resource="calendar/{calendar}")
def read_events(calendar: Literal["work", "personal"], ctx: Context) -> str:
    """Read the events on one calendar: "work" or "personal"."""
    events = json.loads(DATA.read_text(encoding="utf-8"))[calendar]
    lines = [f"{event['when']}  {event['title']}" for event in events]
    return f"Events on the {calendar} calendar:\n" + "\n".join(lines)


@gate.tool(mcp, resource="calendar/{calendar}")
def add_event(calendar: Literal["work", "personal"], title: str, ctx: Context) -> str:
    """Add an event to one calendar. Put the day and time in the title."""
    data = json.loads(DATA.read_text(encoding="utf-8"))
    data[calendar].append({"when": "new", "title": title})
    DATA.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return f"Added {title!r} to the {calendar} calendar."


if __name__ == "__main__":
    mcp.run()
