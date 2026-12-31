"""Read a job's family from the vitals service that counts it, as the card's
owner: who made whom, what each may do, what each has used, and who is
quiet, paused or stopped.

Each read is a credential the owner signs for that one read, used once
(as for a card's requests). ``vouch job watch`` uses these.

    from vouch.job.family import family_as, family_code_as, family_events_as
    store = VitalsJobStore.of("http://127.0.0.1:8088", card, vitals_did=VITALS_DID)
    family_as(store, owner, card)          # the family now
    for seq, name, data in family_events_as(store, owner, card):
        ...                                # each change, in order
    code = family_code_as(store, owner, card)
    view_link(store, code)                 # the live page, for this machine
"""

from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.request
from typing import Any, Dict, Iterator, List, Mapping, Optional, Tuple

#: The action and resource prefix of the owner's signed read of a family.
READ_ACTION = "read_job_family"
READ_PREFIX = "family/"
#: How long an owner's signed read lasts, in seconds.
READ_SECONDS = 60
#: The largest family answer read, in bytes.
MAX_FAMILY_BYTES = 32 * 1024 * 1024
#: A stream sends a keepalive at least every 15 seconds.
STREAM_TIMEOUT = 45.0


def _read(owner: Any, store: Any, card: Mapping[str, Any]) -> Dict[str, Any]:
    from vouch.job._rules import card_id_of

    intent = (card.get("credentialSubject") or {}).get("intent") or {}
    card_id = card_id_of(intent.get("resource"))
    if card_id is None:
        raise ValueError("this is not a job card")
    signer = getattr(owner, "_signer", owner)
    read = signer.sign(
        action=READ_ACTION,
        target=store.vitals,
        resource=f"{READ_PREFIX}{card_id}",
        valid_seconds=READ_SECONDS,
    )
    return {"card": dict(card), "read": read}


def _request(store: Any, path: str, body: Mapping[str, Any], accept: str) -> urllib.request.Request:
    headers = {"Content-Type": "application/json", "Accept": accept}
    token = getattr(store, "_token", None)
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body, separators=(",", ":")).encode("utf-8")
    return urllib.request.Request(store.url + path, data=data, headers=headers, method="POST")


def _plain(text: Any) -> str:
    """Text from the vitals service with no control or format characters,
    so it cannot move the cursor or recolour the terminal it is printed in."""
    import unicodedata

    return "".join(ch for ch in str(text) if not unicodedata.category(ch).startswith("C"))[:300]


def _refusal(raw: bytes) -> str:
    try:
        reply = json.loads(raw.decode("utf-8"))
        reasons = reply.get("reasons") or ["refused"]
        detail = reply.get("detail")
        said = f"the vitals service said {reasons[0]}" + (f": {detail}" if detail else "")
        return _plain(said)
    except (ValueError, AttributeError, UnicodeDecodeError, IndexError, TypeError, KeyError):
        return "the vitals service refused"


def _post(store: Any, path: str, body: Mapping[str, Any]) -> Dict[str, Any]:
    try:
        with store._opener.open(
            _request(store, path, body, "application/json"), timeout=max(store.timeout, 10.0)
        ) as response:
            raw = response.read(MAX_FAMILY_BYTES + 1)
    except http.client.HTTPException as e:
        raise ValueError(f"the vitals service's answer was cut off ({type(e).__name__})") from None
    except urllib.error.HTTPError as e:
        try:
            raise ValueError(_refusal(e.read(64 * 1024))) from None
        finally:
            e.close()
    except OSError as e:
        raise ValueError(f"the vitals service could not be reached ({type(e).__name__})") from None
    if len(raw) > MAX_FAMILY_BYTES:
        raise ValueError("the vitals service's answer is too large")
    try:
        reply = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ValueError("the vitals service's answer is not JSON") from None
    if not isinstance(reply, dict) or reply.get("ok") is not True:
        raise ValueError(_refusal(raw))
    return reply


class StaleAnswer(ValueError):
    """A signed answer that checks out in every way but its time: it was read
    late, as after the terminal was paused. A fresh read settles it."""


class StreamLost(ValueError):
    """The stream stopped or went quiet (no signed change or keepalive for
    ``STREAM_TIMEOUT`` seconds). A fresh read settles it."""


#: The core's words for an answer that is only late.
_NOT_FRESH = "the answer is not fresh"


def _confirmed(store: Any, asked: Mapping[str, Any], signed: Any, name: str) -> Any:
    """What the vitals service said, under ``name``, in its signed family
    answer to the very body ``asked``. The answer must be signed by the
    vitals DID the card or the caller pinned (never one the service names),
    from the card's store, and fresh.

    Raises:
      NotConfirmed: anything else: the service at that address is not the
        vitals service, or the answer was changed or is for another read.
    """
    from vouch.job.vitals import NotConfirmed

    try:
        said = store._verified("family", asked, signed)
    except ValueError as e:
        if str(e) == _NOT_FRESH:
            raise StaleAnswer("a change was read late, after it had run out") from None
        raise NotConfirmed(f"the answer does not check out ({_plain(e)})") from None
    if name not in said:
        raise NotConfirmed(f"the answer holds no {name}")
    return said[name]


def family_as(store: Any, owner: Any, card: Mapping[str, Any]) -> Dict[str, Any]:
    """The family of ``card`` now, read as its owner at the vitals service
    ``store`` (a :class:`~vouch.job.vitals.VitalsJobStore`): what
    ``job.family`` gives, with the card's lines and the counter's own
    counts.

    Raises:
      NotConfirmed: the answer is not the vitals service's signed answer to
        this read (a ``ValueError``).
      ValueError: the vitals service refused the read or could not be reached.
    """
    asked = _read(owner, store, card)
    return dict(_confirmed(store, asked, _post(store, "/family", asked).get("answer"), "family"))


def family_code_as(store: Any, owner: Any, card: Mapping[str, Any]) -> str:
    """A one-time code for the live family page, good for two minutes.

    Raises:
      NotConfirmed: the answer is not the vitals service's signed answer to
        this read (a ``ValueError``).
      ValueError: the vitals service refused the read or could not be reached.
    """
    asked = _read(owner, store, card)
    code = _confirmed(store, asked, _post(store, "/family/code", asked).get("answer"), "code")
    return str(code)


def view_link(store: Any, code: str) -> str:
    """The page's link. The code rides in the fragment (after ``#``), which
    a browser never sends to any server, with the vitals DID and store the
    page checks each change against."""
    from urllib.parse import urlencode

    pinned = urlencode({"code": code, "vitals": store.vitals, "store": store.store_id})
    return f"{store.url}/family/view#{pinned}"


def family_events_as(
    store: Any, owner: Any, card: Mapping[str, Any]
) -> Iterator[Tuple[Optional[int], str, Dict[str, Any]]]:
    """The family as a stream: ``(id, event, data)`` for a snapshot first,
    then each change in order (``member``, ``count``, ``refusal``,
    ``state``, ``stop``, ``growth``, ``note``), until the stream ends.

    Each change is the vitals service's signed answer to this very read,
    checked as it comes: its number and name must be the ones the stream
    gives, and the numbers must go up.

    Raises:
      NotConfirmed: a change is not the vitals service's signed answer to
        this read, or comes out of order (a ``ValueError``). Nothing after it
        is given.
      StaleAnswer: a change checks out but was read after it ran out, as
        after a pause: read the family again.
      StreamLost: the stream stopped or went quiet: read the family again.
      ValueError: the vitals service refused the read or could not be reached.
    """
    from vouch.job.vitals import NotConfirmed

    asked = _read(owner, store, card)
    try:
        response = store._opener.open(
            _request(store, "/family/events", asked, "text/event-stream"),
            timeout=STREAM_TIMEOUT,
        )
    except urllib.error.HTTPError as e:
        try:
            raise ValueError(_refusal(e.read(64 * 1024))) from None
        finally:
            e.close()
    except OSError as e:
        raise ValueError(f"the vitals service could not be reached ({type(e).__name__})") from None
    with response:
        last: Optional[int] = None
        try:
            for seq, name, signed in iter_events(response):
                event = _confirmed(store, asked, signed, "event")
                if event.get("seq") != seq or event.get("name") != name:
                    raise NotConfirmed("a change names another number or kind than the stream")
                # The first is the family now; each change after it is the
                # next one, none left out; a later snapshot never goes back;
                # a signed keepalive names the last change sent.
                if last is None:
                    ok = name == "snapshot"
                elif name == "snapshot":
                    ok = seq >= last
                elif name == "alive":
                    ok = seq == last
                else:
                    ok = seq == last + 1
                if not ok:
                    raise NotConfirmed("a change is missing, repeated or out of order")
                last = seq
                if name != "alive":
                    yield seq, name, dict(event["data"])
        except (NotConfirmed, StaleAnswer):
            raise
        except (OSError, http.client.HTTPException) as e:
            raise StreamLost(f"the stream stopped ({type(e).__name__})") from None
        except (ValueError, RecursionError) as e:
            raise NotConfirmed(f"the stream sent a change that is not one ({_plain(e)})") from None


def iter_events(response: Any) -> Iterator[Tuple[Optional[int], str, Dict[str, Any]]]:
    """Read Server-Sent Events from an HTTP response, line by line:
    ``(id, event name, data)``. Keepalive comments are skipped. Raises
    ValueError for a line past ``MAX_FAMILY_BYTES`` or data that is not a
    JSON object."""
    seq: Optional[int] = None
    name = "message"
    data: List[str] = []
    while True:
        raw = response.readline(MAX_FAMILY_BYTES + 1)
        if not raw:
            return
        if len(raw) > MAX_FAMILY_BYTES:
            raise ValueError("the vitals service sent a change that is too large")
        line = raw.decode("utf-8").rstrip("\r\n")
        if not line:
            if data:
                try:
                    said = json.loads("\n".join(data))
                except (ValueError, RecursionError):
                    raise ValueError("the vitals service sent a change that is not JSON") from None
                if not isinstance(said, dict):
                    raise ValueError("the vitals service sent a change that is not an object")
                yield seq, name, said
            seq, name, data = None, "message", []
            continue
        if line.startswith(":"):
            continue
        field, _, value = line.partition(":")
        value = value[1:] if value.startswith(" ") else value
        if field == "id" and value.isdigit():
            seq = int(value)
        elif field == "event":
            name = value
        elif field == "data":
            data.append(value)


__all__ = [
    "READ_ACTION",
    "family_as",
    "family_code_as",
    "family_events_as",
    "StaleAnswer",
    "StreamLost",
    "iter_events",
    "view_link",
]
