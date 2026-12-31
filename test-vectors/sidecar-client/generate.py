"""
Generate requests.json: the exact bytes the Python sidecar client sends for a
request, and where to, or why it sends nothing.

    PYTHONPATH=. python test-vectors/sidecar-client/generate.py           # write it
    PYTHONPATH=. python test-vectors/sidecar-client/generate.py --check   # is it up to date?

The reference is vouch.servers.sidecar.client.SidecarClient: it talks to the
sidecar's own address with http.client, uses no proxy, follows no redirect,
sends a token over plain http only to this machine, and sends the saved token
only to this machine.

Nothing is sent anywhere: the connection is a stand-in that keeps the bytes.
``python_request`` is also what tests/test_calling_vectors.py runs.
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest import mock

OUT = Path(__file__).resolve().parent / "requests.json"

#: What the stand-in sidecar answers.
ANSWER = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
_PROXIES = ("http_proxy", "https_proxy", "all_proxy", "no_proxy")


def in_tree() -> Any:
    from vouch.servers.sidecar import client

    return client


class _Socket:
    def __init__(self) -> None:
        self.sent = bytearray()

    def sendall(self, data: bytes) -> None:
        self.sent += data

    def makefile(self, *_args: Any, **_named: Any) -> Any:
        import io

        return io.BytesIO(ANSWER)

    def settimeout(self, _seconds: Any) -> None:
        pass

    def setsockopt(self, *_args: Any) -> None:
        pass

    def close(self) -> None:
        pass


def python_request(module: Any, case: Dict[str, Any]) -> Dict[str, Any]:
    """What ``module``'s SidecarClient sends for ``case``, in the shape of
    ``expect``."""
    seen: List[Dict[str, Any]] = []

    def connect(self: Any) -> None:
        sock = _Socket()
        seen.append(
            {
                "host": self.host,
                "port": self.port,
                "tls": isinstance(self, http.client.HTTPSConnection),
                "socket": sock,
            }
        )
        self.sock = sock

    saved = {name: os.environ.pop(name, None) for name in (*_PROXIES, "VOUCH_SIDECAR_TOKEN")}
    saved.update({name.upper(): os.environ.pop(name.upper(), None) for name in _PROXIES})
    try:
        with (
            mock.patch.object(http.client.HTTPConnection, "connect", connect),
            mock.patch.object(http.client.HTTPSConnection, "connect", connect),
            mock.patch.object(module, "_saved_token", lambda: None),
        ):
            client = module.SidecarClient(
                url=case["url"], token=case["token"] or "", timeout_seconds=10
            )
            if case.get("tokenSaved"):
                # As if the token had come from ~/.vouch/sidecar-token.
                client.token, client._from_file = case["token"], True
            try:
                client._call(case["method"], case["path"], case["body"])
            except module.SidecarError as e:
                if seen:
                    return {"refusal": f"sent, then: {e}"}
                return {"refusal": str(e)}
            except Exception as e:  # noqa: BLE001 - a client that fails another way
                return {"failed": f"{type(e).__name__}: {e}"}
    finally:
        for name, value in saved.items():
            if value is not None:
                os.environ[name] = value
    if len(seen) != 1:
        return {"refusal": f"{len(seen)} connections"}
    got = seen[0]
    sent = bytes(got["socket"].sent)
    out = {
        "host": got["host"],
        "port": got["port"],
        "tls": got["tls"],
        "bytesB64": base64.b64encode(sent).decode("ascii"),
    }
    # A token over plain http to a one-word name goes only to the private
    # addresses the name stands for, as SidecarClient._exchange decides.
    if (
        b"\r\nAuthorization:" in sent
        and not got["tls"]
        and not module._is_this_machine(got["host"])
        and module._SERVICE_NAME.fullmatch(got["host"])
    ):
        out["privateOnly"] = True
    return out


def cases() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    local = "http://127.0.0.1:8877"
    intent = {"action": "read", "target": "reports", "resource": "reports/1"}

    def add(
        name: str,
        url: str = local,
        token: Optional[str] = None,
        method: str = "GET",
        path: str = "/health",
        body: Any = None,
        **more: Any,
    ) -> None:
        out.append(
            {
                "name": name,
                "url": url,
                "token": token,
                "method": method,
                "path": path,
                "body": body,
                **more,
            }
        )

    add("health, with no token")
    add("health, with a token", token="t0k3n")
    add("the DID", path="/did", token="t0k3n")
    add("a token of spaces is no token", token="  ")
    add("spaces around a token are not sent", token=" t0k3n\t")
    add(
        "a token of spaces is no token, to another host",
        url="https://partner.example",
        token=" \n ",
    )
    add("the public keys", path="/pubkey")
    add("sign an intent", token="t0k3n", method="POST", path="/sign", body={"intent": intent})
    add(
        "sign with every option",
        token="t0k3n",
        method="POST",
        path="/sign",
        body={
            "intent": intent,
            "validSeconds": 60,
            "reputationScore": 80,
            "credentialStatus": {"type": "BitstringStatusListEntry", "statusListIndex": "7"},
            "parentCredential": [{"id": "urn:uuid:1"}, {"id": "urn:uuid:2"}],
        },
    )
    add(
        "sign post-quantum",
        token="t0k3n",
        method="POST",
        path="/sign/hybrid",
        body={"intent": intent},
    )
    add(
        "sign text outside ASCII",
        method="POST",
        path="/sign/content",
        body={"content": "héllo ✓ \U0001f600 \u2028 </script>"},
    )
    add("an empty body", method="POST", path="/sign", body={})
    add("on localhost", url="http://localhost:8877", token="t0k3n")
    add("on localhost in capitals", url="http://LOCALHOST:8877", token="t0k3n")
    add("on IPv6 loopback", url="http://[::1]:8877", token="t0k3n")
    add("anywhere in 127/8", url="http://127.5.6.7:8877", token="t0k3n")
    add("on IPv6 loopback written in full", url="http://[0:0:0:0:0:0:0:1]:8877", token="t0k3n")
    add("on port 80", url="http://127.0.0.1", token="t0k3n")
    add("with a slash at the end of the address", url="http://127.0.0.1:8877/", token="t0k3n")
    add("under a path", url="http://127.0.0.1:8877/base", token="t0k3n")
    add("over https with a token", url="https://sidecar.example:8443", token="t0k3n")
    add("over https on port 443", url="https://sidecar.example", token="t0k3n")
    add("over https to an IPv6 address", url="https://[2606:4700:4700::1111]:8443", token="t0k3n")
    add("over plain http to another host with no token", url="http://sidecar.example:8877")
    add(
        "a saved token is left out over plain http to another host",
        url="http://sidecar.example:8877",
        token="from-the-file",
        tokenSaved=True,
    )
    add("a saved token goes to this machine", token="from-the-file", tokenSaved=True)
    add(
        "a saved token goes to this machine over https",
        url="https://127.0.0.1:8443",
        token="from-the-file",
        tokenSaved=True,
    )
    add(
        "a saved token is left out over https to another host",
        url="https://partner.example",
        token="from-the-file",
        tokenSaved=True,
        method="POST",
        path="/sign",
        body={"intent": intent},
    )
    add(
        "a saved token is left out over https to another port and host",
        url="https://partner.example:8443",
        token="from-the-file",
        tokenSaved=True,
    )
    # The last four spellings are not a plain host, so a stricter client may
    # refuse the address outright.
    for spelling, url, odd in (
        ("a mapped loopback address", "http://[::ffff:127.0.0.1]:8877", False),
        ("a mapped loopback address in hex", "http://[::ffff:7f00:1]:8877", False),
        ("a compatible loopback address", "http://[::127.0.0.1]:8877", False),
        ("a shorthand loopback address", "http://127.1:8877", True),
        ("a loopback address with a leading zero", "http://127.0.0.01:8877", True),
        ("loopback with a dot at the end", "http://127.0.0.1.:8877", True),
        ("localhost with a dot at the end", "http://localhost.:8877", True),
    ):
        add(f"a token over plain http to {spelling} is refused", url=url, token="t0k3n")
        extra = {"mayRefuse": True} if odd else {}
        add(
            f"a saved token is left out over plain http to {spelling}",
            url=url,
            token="from-the-file",
            tokenSaved=True,
            **extra,
        )
    add(
        "a token over plain http to another host is refused",
        url="http://sidecar.example:8877",
        token="t0k3n",
    )
    add(
        "a token over plain http to a private address is sent",
        url="http://10.0.0.5:8877",
        token="t0k3n",
    )
    add(
        "a token over plain http to a one-word service name is sent",
        url="http://vouch-sidecar:8877",
        token="t0k3n",
    )
    add(
        "a token over https to a one-word service name is sent to any address",
        url="https://vouch-sidecar:8877",
        token="t0k3n",
    )
    add(
        "no token over plain http to a one-word service name may go to any address",
        url="http://vouch-sidecar:8877",
    )
    add(
        "a saved token is left out over plain http to a private address",
        url="http://10.0.0.5:8877",
        token="from-the-file",
        tokenSaved=True,
    )
    add(
        "a token over plain http to a name that starts like localhost is refused",
        url="http://localhost.evil.example:8877",
        token="t0k3n",
    )
    add(
        "a token over plain http to a name that starts like loopback is refused",
        url="http://127.0.0.1.nip.io:8877",
        token="t0k3n",
    )
    add(
        "a user name and password in the address are refused",
        url="http://user:secret@127.0.0.1:8877",
        token="t0k3n",
    )
    add("a user name in the address is refused", url="http://user@127.0.0.1:8877")
    add("an address that is not http is refused", url="ftp://127.0.0.1:8877")
    add("an address with no scheme is refused", url="127.0.0.1:8877")
    add("port 0 is refused", url="http://127.0.0.1:0")
    add("a broken IPv6 address is refused", url="http://[::1:8877")
    add("a port that is not a number is refused", url="http://127.0.0.1:port")
    add("a token with a line break is refused", token="t0k3n\r\nX-Evil: 1")
    add("a token outside ASCII is refused", token="t0kén")
    add("a token with a space is sent", token="t0k 3n")
    add("a query in the address", url="http://127.0.0.1:8877/?x=1", mayRefuse=True)
    add("a fragment in the address", url="http://127.0.0.1:8877#part", mayRefuse=True)
    return out


def build(module: Any) -> Dict[str, Any]:
    made = cases()
    names = [case["name"] for case in made]
    assert len(names) == len(set(names)), "two cases share a name"
    for case in made:
        case["expect"] = python_request(module, case)
    return {
        "description": (
            "The bytes the Python sidecar client sends for a request, and where to, or why it "
            "sends nothing. See README.md."
        ),
        "answer": base64.b64encode(ANSWER).decode("ascii"),
        "cases": made,
    }


def text_of(vector: Dict[str, Any]) -> str:
    return json.dumps(vector, indent=1, ensure_ascii=False) + "\n"


def main() -> int:
    text = text_of(build(in_tree()))
    if "--check" in sys.argv:
        if OUT.read_text(encoding="utf-8") != text:
            print(f"{OUT} is out of date: run this script again", file=sys.stderr)
            return 1
        print(f"{OUT} is up to date")
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
