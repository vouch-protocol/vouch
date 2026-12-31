"""The published lists of revoked grants an issuer keeps on this computer.

``vouch delegate --status-list URL`` gives a grant a slot in the list at
``URL``, and ``vouch revoke`` turns the slot on. Every server that checks a
grant reads the list there, so one command reaches them all.

What is published is small and says nothing about the grants (a signed row of
bits). What this module keeps, next to it, is which slots are taken: a slot is
never given to two grants, not even after the first one ended. Both files are
under ``$VOUCH_DIR/status``, in folders named like the address.
"""

from __future__ import annotations

import json
import os
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, ContextManager, Dict, Iterator, List, Optional, Tuple
from urllib.parse import urlsplit

from vouch import timefmt
from vouch.status.list import StatusList, StatusListError, build_status_list_entry

#: How long a signed list counts. A server's policy takes one for 30 days by
#: default (``statusMaxAge``), so a longer time here would promise too much.
VALID_SECONDS = 30 * 24 * 60 * 60

#: What the record of a list is called: the list's own name and this.
RECORD = ".slots"

_HOST = re.compile(r"[a-z0-9]([a-z0-9.-]{0,252}[a-z0-9])?")
_PART = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._~-]{0,127}")
_VERSION = 1


class IssuedListError(ValueError):
    """The list cannot be used, in words for the person at the command line."""


@dataclass
class IssuedList:
    """One list: its address, who signs it, and its slots."""

    url: str
    issuer: str
    path: str
    revoked: StatusList
    used: StatusList
    #: The grants that have not ended: slot, then who got it, until when, and
    #: the digest of the grant.
    open: Dict[int, Dict[str, str]] = field(default_factory=dict)
    signed_at: Optional[datetime] = None

    # -- finding and keeping it ---------------------------------------------------

    @classmethod
    def at(cls, url: str, issuer: str) -> Tuple["IssuedList", bool]:
        """The list for ``url``, and whether it is a new one.

        Raises:
          IssuedListError: the address cannot be used, or its list belongs to
            another signer.
          OSError: the record cannot be read.
        """
        url, path = place(url)
        # The record is written before the list. Looked for in the other order,
        # a list another command is making now is never without its record.
        in_the_way = os.path.lexists(path)
        if not os.path.lexists(path + RECORD):
            if in_the_way:
                raise IssuedListError(f"the file {path} is in the way. Use another address")
            return cls(url, issuer, path, StatusList(url), StatusList(url)), True
        held = cls._load(path)
        if held.url != url:
            raise IssuedListError(f"{path} already belongs to {held.url}. Use another address")
        if held.issuer != issuer:
            raise IssuedListError(
                f"the list at {url} is signed by {held.issuer}, and a list has one signer. Use "
                "another address"
            )
        return held, False

    @classmethod
    def _load(cls, path: str) -> "IssuedList":
        record = path + RECORD
        try:
            with open(record, encoding="utf-8") as f:
                state = json.load(f)
            if state["version"] != _VERSION:
                raise ValueError
            url, issuer, signed = state["url"], state["issuer"], state["signedAt"]
            held = cls(
                url,
                issuer,
                path,
                StatusList.decode(state["revoked"], url),
                StatusList.decode(state["used"], url),
                {
                    int(slot): {name: str(given[name]) for name in ("to", "until", "grant")}
                    for slot, given in state["open"].items()
                },
                None if signed is None else timefmt.parse_protocol_time(signed),
            )
        except (KeyError, TypeError, ValueError, AttributeError, StatusListError) as e:
            raise IssuedListError(
                f"{record} is damaged, so it is not known which slots are taken. Put it back "
                "from a backup, or use another address"
            ) from e
        held._add_what_is_signed()
        return held

    def _add_what_is_signed(self) -> None:
        """A record put back from a backup can be older than the list next to
        it. What that list revokes stays revoked."""
        try:
            with open(self.path, encoding="utf-8") as f:
                self._add(json.load(f))
        except (OSError, KeyError, TypeError, ValueError, StatusListError):
            return  # no list, or none that can be read: it is written again from the record

    def _add(self, signed: Any) -> int:
        """Revoke what a signed copy of this list revokes. How many slots that
        adds."""
        bits = StatusList.decode(signed["credentialSubject"]["encodedList"], self.url)._bits
        new = 0
        for mine in (self.revoked, self.used):
            if len(mine._bits) != len(bits):
                return 0
            new = new or sum(bin(b & ~a).count("1") for a, b in zip(mine._bits, bits))
            mine._bits = bytearray(a | b for a, b in zip(mine._bits, bits))
        return new

    def add_published(self, there: Any, signer: Any) -> Optional[int]:
        """Revoke what the list on the website revokes: the whole folder here
        may have come from a backup. How many slots that adds, or None when
        ``there`` is no list that ``signer`` signed."""
        from vouch.status.list import verify_status_list_signature

        key = signer.get_public_key_multikey()
        try:
            if there["issuer"] != self.issuer or there["id"] != self.url:
                return None
            if not verify_status_list_signature(there, key_resolver=lambda did, method: key):
                return None
            return self._add(there)
        except (KeyError, TypeError, ValueError, StatusListError):
            return None

    def shows(self, there: Any, slots: List[int]) -> bool:
        """Whether the website's copy of this list still counts and revokes
        these slots, so that nothing is left to publish for them. Its
        signature is the servers' business: they take no list without it."""
        try:
            if there["issuer"] != self.issuer or there["id"] != self.url:
                return False
            if timefmt.parse_protocol_time(there["validUntil"]) <= timefmt.utc_now():
                return False
            listed = StatusList.decode(there["credentialSubject"]["encodedList"], self.url)
            return all(listed.get_status(slot) for slot in slots)
        except (KeyError, TypeError, ValueError, StatusListError):
            return False

    def one_at_a_time(self) -> ContextManager[None]:
        """Hold the list and its record while they are read and written."""
        from vouch.policy._edit import one_at_a_time

        return one_at_a_time(self.path, self.path + RECORD)

    def save(self) -> None:
        """Write the record. Call it inside :meth:`one_at_a_time`."""
        from vouch.policy._edit import replace_text

        now = datetime.now(timezone.utc) - timedelta(days=1)
        self.open = {
            slot: given
            for slot, given in self.open.items()
            if timefmt.parse_protocol_time(given["until"]) > now
        }
        state = {
            "version": _VERSION,
            "url": self.url,
            "issuer": self.issuer,
            "signedAt": None
            if self.signed_at is None
            else timefmt.format_protocol_time(self.signed_at),
            "used": self.used.encode(),
            "revoked": self.revoked.encode(),
            "open": {str(slot): self.open[slot] for slot in sorted(self.open)},
        }
        replace_text(self.path + RECORD, json.dumps(state, indent=2) + "\n")

    # -- its slots ----------------------------------------------------------------

    def take_slot(self) -> int:
        """A free slot, chosen at random so that its number says nothing about
        how many grants there are."""
        for _ in range(1000):
            slot = secrets.randbelow(self.used.length)
            if not self.used.get_status(slot):
                self.used.set_status(slot)
                return slot
        raise IssuedListError(f"the list at {self.url} is full. Use another address")

    def entry(self, slot: int) -> Dict[str, Any]:
        return build_status_list_entry(status_list_credential=self.url, status_list_index=slot)

    def is_revoked(self, slot: int) -> bool:
        return self.revoked.get_status(slot)

    # -- signing it ---------------------------------------------------------------

    @property
    def good_until(self) -> Optional[datetime]:
        if self.signed_at is None:
            return None
        return self.signed_at + timedelta(seconds=VALID_SECONDS)

    def sign(self, signer: Any) -> None:
        """Sign the list as it is now, with the proofs `vouch delegate` puts on
        a grant (Ed25519 and ML-DSA when the signer holds that key), and write
        the file to publish."""
        from vouch.policy._edit import replace_text

        now = timefmt.utc_now()
        signed = signer.sign_status_list(self.revoked, valid_seconds=VALID_SECONDS, valid_from=now)
        replace_text(self.path, json.dumps(signed, indent=2) + "\n")
        if os.name == "posix":
            os.chmod(self.path, 0o644)  # what a web server gives to everyone
        self.signed_at = now


def place(url: str) -> Tuple[str, str]:
    """The address as it is signed, and the file its list is kept in.

    Raises:
      IssuedListError: servers would not fetch it, or it has no plain name.
    """
    from vouch.policy._file import vouch_dir

    example = "for example https://yourcompany.com/vouch-status.json"
    url = url.strip()
    if any(ord(c) <= 32 for c in url):
        raise IssuedListError(f"--status-list takes the https address of a file, {example}")
    parts = urlsplit(url)
    try:
        host, port = (parts.hostname or "").lower(), parts.port
    except ValueError:
        host, port = "", None
    if parts.scheme.lower() != "https" or not _HOST.fullmatch(host):
        raise IssuedListError(f"--status-list takes the https address of a file, {example}")
    names = parts.path.split("/")[1:]
    plain = all(_PART.fullmatch(name) for name in names) and not names[-1:] == []
    if not plain or parts.query or parts.fragment or "@" in parts.netloc or url[-1:] in "?#":
        raise IssuedListError(
            f"--status-list takes the plain address of a file, {example} (letters, digits, and "
            ". _ ~ - in its name)"
        )
    if names[-1].endswith(RECORD):
        raise IssuedListError(f"a list's name cannot end in {RECORD}")
    site = host if port in (None, 443) else f"{host}_{port}"
    full = f"https://{host}{'' if port in (None, 443) else f':{port}'}/{'/'.join(names)}"
    return full, os.path.join(vouch_dir(), "status", site, *names)


@dataclass(frozen=True)
class Published:
    """What the website has at a list's address."""

    #: Whether there is a list. None when nobody answered, so it is not known.
    there: Optional[bool]
    listed: Any = None
    #: Whether the website sends that address on to another one, which a server
    #: does not follow.
    moved: bool = False


def published(url: str) -> Published:
    """What there is at ``url`` now."""
    from vouch.net import fetch

    try:
        found = fetch.StatusListFetcher().get(url, timeout=5)
    except fetch.StatusListFetchError as e:
        # 404 and 410 say there is nothing; an answer that is no list is, for
        # this question, nothing as well.
        said = str(e.__cause__)
        if isinstance(e.__cause__, ValueError) or re.match(r"HTTP 4(04|10) ", said):
            return Published(False)
        return Published(None, moved=re.match(r"HTTP 3\d\d ", said) is not None)
    kinds = found.get("type")
    if "BitstringStatusListCredential" in (kinds if isinstance(kinds, list) else [kinds]):
        return Published(True, found)
    return Published(False)


def all_lists(broken: List[str]) -> Iterator[IssuedList]:
    """Every list this computer keeps. What is wrong with a record that cannot
    be read goes into ``broken``, and the others go on working."""
    from vouch.policy._file import vouch_dir

    for folder, folders, names in os.walk(os.path.join(vouch_dir(), "status")):
        folders.sort()
        for name in sorted(names):
            if name.endswith(RECORD):
                try:
                    yield IssuedList._load(os.path.join(folder, name)[: -len(RECORD)])
                except (IssuedListError, OSError) as e:
                    broken.append(str(e))


def slots_for(
    broken: List[str], *, grant: Optional[str] = None, did: Optional[str] = None
) -> List[Tuple[IssuedList, List[int]]]:
    """The lists with a slot for the grant with that digest, or for every open
    grant to that agent. ``broken``: see :func:`all_lists`."""
    from vouch.policy._revoked import refused_by

    def meant(given: Dict[str, str]) -> bool:
        if grant is not None:
            return given["grant"] == grant
        asked = json.dumps({"version": 1, "revoked": [{"did": did}]})
        found = refused_by(asked, {"issuer": given["to"]})
        return found is not None and found[0] == "revoked_here:agent"

    found = (
        (held, [slot for slot, given in held.open.items() if meant(given)])
        for held in all_lists(broken)
    )
    return [(held, slots) for held, slots in found if slots]


def slot_named_by(grant: Dict[str, Any], digest: str) -> List[Tuple[IssuedList, List[int]]]:
    """The slot a grant itself names, in a list this computer keeps: for a
    grant the record has lost, because an older copy was put back, say. Only
    the word of a grant whose signature was checked counts."""
    said = grant.get("credentialStatus")
    issuer, subject = grant.get("issuer"), grant.get("credentialSubject")
    if isinstance(issuer, dict):
        issuer = issuer.get("id")
    intent = subject.get("intent") if isinstance(subject, dict) else None
    to = intent.get("delegatee") if isinstance(intent, dict) else None
    until = grant.get("validUntil")
    for entry in said if isinstance(said, list) else [said]:
        if not isinstance(entry, dict) or entry.get("statusPurpose") != "revocation":
            continue
        slot = str(entry.get("statusListIndex"))
        for held in all_lists([]):
            if (held.url, held.issuer) != (entry.get("statusListCredential"), issuer):
                continue
            if re.fullmatch(r"[0-9]{1,9}", slot) and int(slot) < held.used.length:
                held.open[int(slot)] = {"to": str(to), "until": str(until), "grant": digest}
                return [(held, [int(slot)])]
    return []


__all__ = [
    "IssuedList",
    "IssuedListError",
    "Published",
    "VALID_SECONDS",
    "all_lists",
    "place",
    "published",
    "slot_named_by",
    "slots_for",
]
