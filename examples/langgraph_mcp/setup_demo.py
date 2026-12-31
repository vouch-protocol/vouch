#!/usr/bin/env python3
"""Set up the demo: a company, its agent, a grant between them, and a calendar server.

    python setup_demo.py PATH

Everything goes into PATH, one folder per party, so nothing here reads or
writes your own ~/.vouch:

    company/     the company's key, and the state of its revocation list
    agent/       the agent's key, and the grant the company gave it
    server/      the calendar server's settings, rules, calendars and log
    published/   what the company publishes: its signed revocation list

run_demo.py calls this for you, in a fresh folder each time.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict

from vouch import Signer
from vouch.keys import MLDSA, KeyManager, generate_identity
from vouch.status.list import FilesystemStatusListStore, StatusList, build_status_list_entry

# Where the company publishes its signed revocation list. In a real deployment
# this is an https URL the company serves. Here the list is a file in
# published/, and the calendar server reads that file for this URL.
STATUS_LIST_URL = "https://company.example/status/agents"
STATUS_LIST_FILE = "agents-status.json"

# The one thing the company lets its agent do.
GRANT = {"action": "read_events", "target": "calendar", "resource": "calendar/work"}
GRANT_HOURS = 4


def keystore(home: Path) -> KeyManager:
    """The keystore inside one party's own folder (never your ~/.vouch)."""
    return KeyManager(key_dir=str(home / ".vouch" / "keys"))


def load_signer(home: Path) -> Signer:
    """The signer for the one identity saved in ``home``."""
    store = keystore(home)
    (entry,) = store.list_identities()
    identity = store.load_identity(entry["did"])
    # from_keypair keeps both keys, so it signs with Ed25519 and ML-DSA.
    return Signer.from_keypair(identity)


def pin_of(identity: Any) -> Dict[str, str]:
    """Both public keys of a did:key identity, as a policy's trust.keys pins them."""
    return {
        "ed25519": identity.did[len("did:key:") :],
        "mldsa": identity.key_for(MLDSA).public_key,
    }


def write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def publish_status_list(folder: Path, status: StatusList) -> None:
    """The company signs its revocation list and publishes it."""
    company = load_signer(folder / "company")
    write_json(folder / "published" / STATUS_LIST_FILE, company.sign_status_list(status))


def sample_calendars() -> Dict[str, Any]:
    """A few events over the coming days, so the calendars look lived in."""
    today = dt.date.today()
    weekdays = []
    day = today
    while len(weekdays) < 4:
        day += dt.timedelta(days=1)
        if day.weekday() < 5:
            weekdays.append(day)
    saturday = today + dt.timedelta(days=(5 - today.weekday()) % 7 or 7)

    def when(d: dt.date, time: str) -> str:
        return f"{d:%a %d %b} {time}"

    return {
        "work": [
            {"when": when(weekdays[0], "09:30"), "title": "Team standup"},
            {"when": when(weekdays[1], "14:00"), "title": "Roadmap sync"},
            {"when": when(weekdays[2], "11:00"), "title": "1:1 with Priya"},
            {"when": when(weekdays[3], "16:00"), "title": "Quarterly planning"},
        ],
        "personal": [
            {"when": when(saturday, "10:00"), "title": "Dentist"},
            {"when": when(saturday + dt.timedelta(days=1), "19:30"), "title": "Family dinner"},
        ],
    }


def setup(folder: Path) -> Dict[str, Any]:
    """Make the company, the agent, the grant and the server settings in ``folder``.

    Returns the company DID, the agent DID and the grant.
    """
    folder = folder.resolve()
    if folder.exists() and any(folder.iterdir()):
        raise SystemExit(f"setup: {folder} is not empty; choose a new folder")
    for name in ("company", "agent", "server", "published"):
        (folder / name).mkdir(parents=True, exist_ok=True)

    # 1. Two identities, each a did:key. The DID carries the public key, so
    #    anyone can check what it signs offline, with nothing hosted. These
    #    are throwaway demo keys, saved with no lock on purpose (plain=True),
    #    so the demo runs the same on any computer, with or without an OS
    #    vault. The keystore warns about that, so the warning is turned down
    #    here. Real keys get the OS vault, a passphrase, a KMS or a hardware key.
    company, agent = generate_identity(), generate_identity()
    keys_log = logging.getLogger("vouch.keys")
    level = keys_log.level
    keys_log.setLevel(logging.ERROR)
    try:
        keystore(folder / "company").save_identity(company, plain=True)
        keystore(folder / "agent").save_identity(agent, plain=True)
    finally:
        keys_log.setLevel(level)

    # 2. The company keeps a revocation list: one bit per grant it issues.
    #    The list's state stays with the company; the signed list is published.
    status = StatusList(status_list_id=STATUS_LIST_URL)
    index = status.allocate_index()
    FilesystemStatusListStore(str(folder / "company" / "status-list.json")).save(status)
    write_json(folder / "company" / "issued.json", {agent.did: index})
    publish_status_list(folder, status)

    # 3. The grant: the company lets the agent read the work calendar, for a
    #    few hours. It names the agent as delegatee and points at its bit on
    #    the revocation list. The agent keeps it.
    grant = load_signer(folder / "company").sign(
        {**GRANT, "delegatee": agent.did},
        valid_seconds=GRANT_HOURS * 3600,
        credential_status=build_status_list_entry(
            status_list_credential=STATUS_LIST_URL, status_list_index=index
        ),
    )
    write_json(folder / "agent" / "grant.json", grant)

    # 4. The calendar server. It trusts the company as the root of every
    #    grant. Its policy says what it lets this agent call at most: both
    #    tools, on any calendar. The grant is what narrows that down.
    server = folder / "server"
    write_json(
        server / "vouch-policy.json",
        {
            "version": 1,
            "target": "calendar",
            "trust": {
                "issuers": [agent.did],
                "roots": [company.did],
                # A did:key names only its Ed25519 key, so the server pins
                # both keys of the company and of the agent.
                "keys": {who.did: pin_of(who) for who in (company, agent)},
            },
            "rules": [
                {
                    "did": agent.did,
                    "allow": [
                        {"id": "calendar-tools", "action": tool, "resource": "calendar/**"}
                        for tool in ("read_events", "add_event")
                    ],
                }
            ],
        },
    )
    write_json(server / "calendars.json", sample_calendars())
    settings = {
        "HOME": server,
        "VOUCH_POLICY": server / "vouch-policy.json",
        "STATUS_LIST_URL": STATUS_LIST_URL,
        "STATUS_LIST_FILE": folder / "published" / STATUS_LIST_FILE,
        "CALENDAR_DATA": server / "calendars.json",
        "CALENDAR_LOG": server / "calendar.log",
    }
    lines = [f"{key}={value}" for key, value in settings.items()]
    (server / "server.env").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (server / "calendar.log").touch()

    return {"company": company.did, "agent": agent.did, "grant": grant}


def revoke_agent(folder: Path) -> None:
    """The company revokes its agent's grant: it sets the grant's bit on its
    revocation list, signs the list again, and publishes it."""
    folder = folder.resolve()
    store = FilesystemStatusListStore(str(folder / "company" / "status-list.json"))
    status = store.load()
    for index in read_json(folder / "company" / "issued.json").values():
        status.revoke(index)
    store.save(status)
    publish_status_list(folder, status)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: setup_demo.py PATH")
    made = setup(Path(sys.argv[1]))
    print(f"company: {made['company']}")
    print(f"agent:   {made['agent']}")
    print(f"grant:   read_events on calendar/work, until {made['grant']['validUntil']}")
