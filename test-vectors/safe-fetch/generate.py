"""
Generate the safe-fetch vectors: which addresses may be fetched from, what is
fetched for a DID or a status list, and what is made of the bytes that come
back. Python's vouch.net and vouch.did made every answer, except where
README.md says otherwise.

    PYTHONPATH=. python test-vectors/safe-fetch/generate.py           # write them
    PYTHONPATH=. python test-vectors/safe-fetch/generate.py --check   # are they up to date?

Nothing here reaches the network: a name is looked up by a stand-in, and the
answers are read from the bytes of the case. ``python_addresses``,
``python_url`` and ``python_answer`` are also what tests/test_calling_vectors.py
runs.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import socket
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple
from unittest import mock

HERE = Path(__file__).resolve().parent
FILES = ("addresses.json", "urls.json", "answers.json")

#: The address a name is looked up to here. Nothing is sent to it.
LOOKED_UP = "93.184.215.14"
SCID = "QmUy89VrfryQ254CeHZzQfmcKqByPoKNGqYykP3SeXuegQ"

MiB = 1024 * 1024
LIMITS = {"document": MiB, "log": MiB, "statusList": 5 * MiB}
ACCEPT = {
    "document": "application/did+json, application/json",
    "log": "text/jsonl, application/jsonl, application/json",
    "statusList": "application/vc+ld+json, application/ld+json, application/json",
}
URL_OF = {
    "document": "https://example.com/.well-known/did.json",
    "log": "https://example.com/.well-known/did.jsonl",
    "statusList": "https://example.com/status/1",
}


# -- which addresses are public ------------------------------------------------------------
#
# The one table every language uses. It refuses what Python 3.13 or the
# TypeScript SDK refuses, and judges 64:ff9b::/96 (NAT64) by the IPv4
# address inside it, as TypeScript does.

V4_REFUSED = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
]
V6_REFUSED = [
    "::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/23",
    "2001:db8::/32",
    "2002::/16",
    "3fff::/20",
    "5f00::/16",
    "fc00::/7",
    "fe80::/10",
    "fec0::/10",
    "ff00::/8",
]
V6_BY_IPV4 = ["::ffff:0:0/96", "64:ff9b::/96"]
V6_GLOBAL = "2000::/3"

#: Ranges where CPython's own answer is not the table's on some release from
#: 3.9 to 3.13 (its table changed in 3.12.4 and 3.13). A case with an address
#: in one of them is listed under pythonDiffers.
PYTHON_VARIES = [
    "192.0.0.0/24",
    "192.88.99.0/24",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "2001::/23",
    "2002::/16",
    "3fff::/20",
    "5f00::/16",
]


def _in(address: Any, ranges: List[str]) -> bool:
    return any(
        address.version == ipaddress.ip_network(r).version and address in ipaddress.ip_network(r)
        for r in ranges
    )


def _address(text: Any) -> Any:
    """The address ``text`` writes, or None. Text with a zone (``%``), or any
    space or other mark around it, is no address here."""
    if not isinstance(text, str) or "%" in text or text != text.strip() or not text.isascii():
        return None
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def table_public(text: Any) -> bool:
    address = _address(text)
    if address is None:
        return False
    if address.version == 4:
        return not _in(address, V4_REFUSED)
    if _in(address, V6_BY_IPV4):
        inside = ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
        return not _in(inside, V4_REFUSED)
    return not _in(address, V6_REFUSED) and _in(address, [V6_GLOBAL])


def python_addresses(ips: List[Any]) -> Dict[str, Any]:
    """Python's answer for one lookup's addresses (vouch.net.ssrf)."""
    from vouch.net import ssrf

    if not ips:
        return {"allowed": False, "address": None}
    for ip in ips:
        if not ssrf._ip_is_public(ip):
            return {"allowed": False, "address": ip}
    return {"allowed": True}


def table_addresses(ips: List[Any]) -> Dict[str, Any]:
    if not ips:
        return {"allowed": False, "address": None}
    for ip in ips:
        if not table_public(ip):
            return {"allowed": False, "address": ip}
    return {"allowed": True}


def _varies(ips: List[Any]) -> bool:
    for ip in ips:
        address = _address(ip if not isinstance(ip, str) else ip.split("%")[0].strip())
        if address is not None and _in(address, PYTHON_VARIES):
            return True
        if isinstance(ip, str) and "%" in ip:
            return True  # a zone: CPython 3.9 reads some of them
    return False


def address_cases() -> List[Tuple[str, List[Any]]]:
    single = [
        ("a public IPv4 address", "8.8.8.8"),
        ("another public IPv4 address", "93.184.215.14"),
        ("the last public address before 10/8", "9.255.255.255"),
        ("the first public address after 10/8", "11.0.0.0"),
        ("this network", "0.0.0.0"),
        ("this network, inside", "0.1.2.3"),
        ("private 10/8", "10.0.0.1"),
        ("private 10/8, its end", "10.255.255.255"),
        ("shared address space", "100.64.0.1"),
        ("shared address space, its end", "100.127.255.255"),
        ("just past shared address space", "100.128.0.0"),
        ("loopback", "127.0.0.1"),
        ("loopback, anywhere in 127/8", "127.1.2.3"),
        ("link-local", "169.254.1.1"),
        ("the cloud metadata address", "169.254.169.254"),
        ("private 172.16/12", "172.16.0.1"),
        ("private 172.16/12, its end", "172.31.255.255"),
        ("just past 172.16/12", "172.32.0.0"),
        ("IETF protocol assignments", "192.0.0.1"),
        ("IETF protocol assignments, 192.0.0.9", "192.0.0.9"),
        ("IETF protocol assignments, 192.0.0.10", "192.0.0.10"),
        ("documentation 192.0.2/24", "192.0.2.1"),
        ("the old 6to4 relay address", "192.88.99.1"),
        ("private 192.168/16", "192.168.1.1"),
        ("benchmarking", "198.18.0.1"),
        ("benchmarking, its end", "198.19.255.255"),
        ("documentation 198.51.100/24", "198.51.100.1"),
        ("documentation 203.0.113/24", "203.0.113.1"),
        ("multicast", "224.0.0.1"),
        ("multicast, its end", "239.255.255.255"),
        ("reserved 240/4", "240.0.0.1"),
        ("broadcast", "255.255.255.255"),
        ("a public IPv6 address", "2606:4700:4700::1111"),
        ("a public IPv6 address in capitals", "2606:4700:4700::ABCD"),
        ("a public IPv6 address written in full", "2001:4860:4860:0000:0000:0000:0000:8888"),
        ("the unspecified IPv6 address", "::"),
        ("IPv6 loopback", "::1"),
        ("IPv4-compatible, public inside", "::8.8.8.8"),
        ("IPv4-mapped, public inside", "::ffff:8.8.8.8"),
        ("IPv4-mapped in hex, public inside", "::ffff:808:808"),
        ("IPv4-mapped, loopback inside", "::ffff:127.0.0.1"),
        ("IPv4-mapped, private inside", "::ffff:10.0.0.1"),
        ("IPv4-mapped, metadata inside", "::ffff:169.254.169.254"),
        ("NAT64, public inside", "64:ff9b::8.8.8.8"),
        ("NAT64 in hex, public inside", "64:ff9b::808:808"),
        ("NAT64, private inside", "64:ff9b::10.0.0.1"),
        ("NAT64, loopback inside", "64:ff9b::127.0.0.1"),
        ("NAT64, metadata inside", "64:ff9b::a9fe:a9fe"),
        ("NAT64, shared address space inside", "64:ff9b::100.64.0.1"),
        ("local NAT64", "64:ff9b:1::8.8.8.8"),
        ("discard-only", "100::1"),
        ("Teredo", "2001::1"),
        ("Teredo carrying a public address", "2001:0:4136:e378:8000:63bf:3fff:fdd2"),
        ("IETF protocol assignments, 2001:1::1", "2001:1::1"),
        ("IETF protocol assignments, 2001:4:112::", "2001:4:112::1"),
        ("ORCHIDv2", "2001:20::1"),
        ("drone remote ID", "2001:30::1"),
        ("benchmarking IPv6", "2001:2::1"),
        ("documentation IPv6", "2001:db8::1"),
        ("6to4, public inside", "2002:808:808::1"),
        ("6to4, private inside", "2002:a00:1::1"),
        ("documentation 3fff::/20", "3fff::1"),
        ("segment routing", "5f00::1"),
        ("unique local", "fc00::1"),
        ("unique local, fd", "fd12:3456:789a::1"),
        ("link-local IPv6", "fe80::1"),
        ("site-local", "fec0::1"),
        ("IPv6 multicast", "ff02::1"),
        ("reserved, below 2000::/3", "1000::1"),
        ("reserved, above 2000::/3", "4000::1"),
        ("the last address of 2000::/3", "3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ]
    odd = [
        ("empty text", ""),
        ("a name", "example.com"),
        ("three parts", "8.8.8"),
        ("five parts", "8.8.8.8.8"),
        ("a part past 255", "256.8.8.8"),
        ("a leading zero", "08.8.8.8"),
        ("a leading zero that reads as private", "010.0.0.1"),
        ("hex parts", "0x7f.0.0.1"),
        ("one number", "134744072"),
        ("a trailing dot", "8.8.8.8."),
        ("a space before", " 8.8.8.8"),
        ("a line break after", "8.8.8.8\n"),
        ("brackets", "[2606:4700:4700::1111]"),
        ("a zone on a public address", "2606:4700:4700::1111%eth0"),
        ("a zone on a link-local address", "fe80::1%eth0"),
        ("two double colons", "2001::db8::1"),
        ("too many groups", "1:2:3:4:5:6:7:8:9"),
        ("a group of five digits", "2001:04860::1"),
        ("a full-width digit", "\uff18.8.8.8"),
        ("not text", 134744072),
    ]
    lists = [
        ("two public addresses", ["8.8.8.8", "2606:4700:4700::1111"]),
        ("one private address among public ones", ["8.8.8.8", "10.0.0.1", "1.1.1.1"]),
        ("a private address first", ["127.0.0.1", "8.8.8.8"]),
        ("a public address given twice", ["8.8.8.8", "8.8.8.8"]),
        ("an IPv6 loopback among public ones", ["8.8.8.8", "::1"]),
        ("a mapped private address among public ones", ["8.8.8.8", "::ffff:192.168.0.1"]),
        ("something that is no address among public ones", ["8.8.8.8", "example.com"]),
        ("no address at all", []),
    ]
    return [(n, [ip]) for n, ip in single + odd] + lists


def build_addresses() -> Dict[str, Any]:
    cases, differs = [], []
    for name, ips in address_cases():
        expect = table_addresses(ips)
        cases.append({"name": name, "ips": ips, "expect": expect})
        if python_addresses(ips) != expect or _varies(ips):
            differs.append(name)
    return {
        "description": "Which addresses a fetch may connect to. See README.md.",
        "refused": {
            "ipv4": V4_REFUSED,
            "ipv6": V6_REFUSED,
            "ipv6ByIpv4": V6_BY_IPV4,
            "ipv6Global": V6_GLOBAL,
        },
        "pythonDiffers": differs,
        "cases": cases,
    }


# -- one fetch, with the network replaced -------------------------------------------------


class _NeedMore(BaseException):
    """The reader asked for more bytes than the case has, before the end."""


class _Socket:
    """A socket that keeps what is sent and answers with ``answer``. With
    ``ended`` False it does not close after the last byte."""

    def __init__(self, answer: bytes, ended: bool = True) -> None:
        self.sent = bytearray()
        self.answer = bytearray(answer)
        self.ended = ended

    def sendall(self, data: bytes) -> None:
        self.sent += data

    def recv(self, size: int) -> bytes:
        if not self.answer:
            if not self.ended:
                raise _NeedMore()
            return b""
        out = bytes(self.answer[:size])
        del self.answer[:size]
        return out

    def settimeout(self, _seconds: Any) -> None:
        pass

    def setsockopt(self, *_args: Any) -> None:
        pass

    def close(self) -> None:
        pass


def _lookup(host: str, port: Any, *rest: Any, **named: Any) -> Any:
    """socket.getaddrinfo for names any resolver could look up: each is
    ``LOOKED_UP``. Anything else does not resolve."""
    if not re.fullmatch(r"(?:[A-Za-z0-9_-]{1,63}\.)*[A-Za-z0-9_-]{1,63}\.?", host or ""):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (LOOKED_UP, port))]


def fetch(url: str, kind: str, answer: bytes, ended: bool = True) -> Dict[str, Any]:
    """One GET of ``url`` by vouch.net.ssrf with the limits of ``kind``: what was
    sent and to where, and the body, or the refusal."""
    from vouch.net import ssrf

    seen: Dict[str, Any] = {}

    class Connection(ssrf._PinnedHTTPSConnection):
        def connect(self) -> None:
            seen.update(host=self.host, port=self.port, ip=self._pinned_ip)
            self.sock = seen["socket"] = _Socket(answer, ended)
            self._watch(self.sock)

    out: Dict[str, Any] = {}
    with mock.patch.object(socket, "getaddrinfo", _lookup):
        try:
            out["body"] = ssrf._fetch(
                url,
                deadline=10.0,
                max_bytes=LIMITS[kind],
                max_redirects=0,
                accept=ACCEPT[kind],
                connection=Connection,
                framed=kind != "document",
            )
        except _NeedMore:
            out["more"] = True
        except (ssrf.SSRFError, ssrf.FetchError) as e:
            out["refusal"] = str(e)
            out["ssrf"] = isinstance(e, ssrf.SSRFError)
    if "socket" in seen:
        out.update(
            host=seen["host"], port=seen["port"], ip=seen["ip"], request=bytes(seen["socket"].sent)
        )
    return out


# -- what is fetched --------------------------------------------------------------------

#: An answer good enough for any kind, to get a request sent.
_OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"


def python_url(case: Dict[str, Any]) -> Dict[str, Any]:
    """What Python fetches for ``case``, in the shape of ``expect``, with
    ``stage`` for a refusal."""
    from vouch.did import web as did_web, webvh as did_webvh
    from vouch.net import hosts as net_hosts
    from vouch.net.fetch import StatusListFetchError

    kind, hosts = case["kind"], net_hosts.as_hosts(case.get("hosts"))
    try:
        if kind == "statusList":
            url = case["url"]
            if hosts:
                net_hosts.check_list_url(url, hosts)
            net_hosts.check_plain_https(url)
            if not url.startswith("https://"):
                raise StatusListFetchError("status list URL must be https://")
        else:
            if hosts:
                net_hosts.check_did(case["did"], hosts)
            to_url = did_web.did_web_to_url if kind == "document" else did_webvh.did_webvh_to_url
            url = to_url(case["did"])
    except (ValueError, StatusListFetchError) as e:
        return {"refusal": str(e), "stage": "fetchUrl"}
    got = fetch(url, kind, _OK)
    if "refusal" in got:
        return {"refusal": got["refusal"], "stage": "lookup" if got["ssrf"] else "fetchUrl"}
    return {
        "url": url,
        "host": got["host"],
        "port": got["port"],
        "accept": ACCEPT[kind],
        "maxBytes": LIMITS[kind],
        "request": got["request"].decode("ascii"),
    }


def url_cases() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []

    def doc(name: str, did: str, **more: Any) -> None:
        out.append({"name": name, "kind": "document", "did": did, **more})

    def log(name: str, did: str, **more: Any) -> None:
        out.append({"name": name, "kind": "log", "did": did, **more})

    def lst(name: str, url: str, **more: Any) -> None:
        out.append({"name": name, "kind": "statusList", "url": url, **more})

    doc("a did:web at the root", "did:web:example.com")
    doc("a did:web with a path", "did:web:example.com:user:alice")
    doc("a did:web with a port", "did:web:example.com%3A8443")
    doc("a did:web with the port in lower case", "did:web:example.com%3a8443:a")
    doc("a did:web on port 443", "did:web:example.com%3A443")
    doc("a did:web on the highest port", "did:web:example.com%3A65535")
    doc("a did:web in capitals", "did:web:Example.COM")
    doc("a did:web under punycode", "did:web:xn--exmple-cua.com")
    doc("a did:web with an encoded @ in its path", "did:web:example.com:user%40home")
    doc("a did:web with an @ in its path", "did:web:example.com:a@b")
    doc("a did:web with an escape in its path", "did:web:example.com:a%41b")
    doc("a did:web with an encoded space in its path", "did:web:example.com:a%20b")
    doc("a did:web on localhost", "did:web:localhost", mayRefuse=True)
    doc("a did:web on port 0", "did:web:example.com%3A0")
    doc("a did:web on a port past 65535", "did:web:example.com%3A65536")
    doc("a did:web on a port with a leading zero", "did:web:example.com%3A0443")
    doc("a did:web with another escape in its host", "did:web:exa%6Dple.com")
    doc("a did:web on an IPv4 address", "did:web:93.184.215.14")
    doc("a did:web on loopback", "did:web:127.0.0.1")
    doc("a did:web on a number", "did:web:2130706433")
    doc("a did:web on hex parts", "did:web:0x7f.1")
    doc("a did:web with a letter outside ASCII", "did:web:exämple.com")
    doc("a did:web with an empty label", "did:web:example..com")
    doc("a did:web with a trailing dot", "did:web:example.com.")
    doc("a did:web whose label starts with a hyphen", "did:web:-example.com")
    doc("a did:web with a label of 64 letters", "did:web:" + "a" * 64 + ".com")
    doc("a did:web host of 254 letters", "did:web:" + ".".join(["a" * 63] * 4)[:254])
    doc("a did:web with no host", "did:web:")
    doc("a did:web with an empty path part", "did:web:example.com::x")
    doc("a did:web with a climb in its path", "did:web:example.com:..")
    doc("a did:web with an encoded climb in its path", "did:web:example.com:%2e%2e")
    doc("a did:web with an encoded slash in its path", "did:web:example.com:a%2Fb")
    doc("a did:web with an encoded question mark in its path", "did:web:example.com:a%3Fb")
    doc("a did:web with a broken escape in its path", "did:web:example.com:a%zz")
    doc("a did:web with a space in its path", "did:web:example.com:a b")
    doc("not a did:web", "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK")
    doc("a did:web the hosts list", "did:web:example.com", hosts=["example.com"])
    doc(
        "a did:web on port 443 the hosts list without it",
        "did:web:example.com%3A443",
        hosts=["example.com"],
    )
    doc("a did:web the hosts list on port 443", "did:web:example.com", hosts=["example.com:443"])
    doc("a did:web the hosts list in capitals", "did:web:example.com", hosts=["EXAMPLE.com"])
    doc(
        "a did:web on another port than the hosts list",
        "did:web:example.com%3A8443",
        hosts=["example.com"],
    )
    doc("a did:web the hosts list does not name", "did:web:example.com", hosts=["other.example"])
    doc(
        "a did:web under a host the hosts list names",
        "did:web:a.example.com",
        hosts=["example.com"],
    )
    doc("a broken did:web with a hosts list", "did:web:example..com", hosts=["example.com"])

    log("a did:webvh at the root", f"did:webvh:{SCID}:example.com")
    log("a did:webvh with a path and a port", f"did:webvh:{SCID}:example.com%3A3000:dids:issuer")
    log("a did:webvh with a short SCID", "did:webvh:QmUy89:example.com")
    log("a did:webvh on localhost", f"did:webvh:{SCID}:localhost")
    log("a did:webvh on an IPv4 address", f"did:webvh:{SCID}:93.184.215.14")
    log("a did:webvh URL", f"did:webvh:{SCID}:example.com/path")
    log("a did:webvh the hosts list", f"did:webvh:{SCID}:example.com", hosts=["example.com"])
    log(
        "a did:webvh the hosts list does not name",
        f"did:webvh:{SCID}:example.com",
        hosts=["other.example"],
    )

    lst("a status list", "https://example.com/status/1")
    lst("a status list with a port", "https://example.com:8443/status/1")
    lst("a status list on port 443", "https://example.com:443/status/1")
    lst("a status list with a query", "https://example.com/status?list=1&b=2")
    lst("a status list with a fragment", "https://example.com/status/1#part")
    lst("a status list at the root with no path", "https://example.com")
    lst("a status list with escapes in its path", "https://example.com/a%20b/%2e%2e/c")
    lst("a status list on a host in capitals", "https://Example.COM/status/1")
    lst(
        "a status list on a name with a trailing dot",
        "https://example.com./status/1",
        mayRefuse=True,
    )
    lst("a status list on a public IPv4 address", "https://93.184.215.14/status/1")
    lst("a status list on a public IPv6 address", "https://[2606:4700:4700::1111]/status/1")
    lst("a status list on a loopback address", "https://127.0.0.1/status/1")
    lst("a status list on IPv6 loopback", "https://[::1]/status/1")
    lst("a status list on the metadata address", "https://169.254.169.254/latest")
    lst("a status list on a mapped private address", "https://[::ffff:10.0.0.1]/status/1")
    lst("a status list over http", "http://example.com/status/1")
    lst("a status list with HTTPS in capitals", "HTTPS://example.com/status/1")
    lst("a status list with a user name", "https://user@example.com/status/1")
    lst("a status list with a user name and password", "https://user:pw@example.com/status/1")
    lst("a status list behind a backslash", "https://example.com\\@evil.example/status/1")
    lst("a status list with a space in its host", "https://exa mple.com/status/1")
    lst("a status list with a tab in its host", "https://exa\tmple.com/status/1")
    lst("a status list with a line break in its host", "https://example.com\n.evil/status/1")
    lst("a status list with no host", "https:///status/1")
    lst("a status list with an escape in its host", "https://ex%61mple.com/status/1")
    lst("a status list on port 0", "https://example.com:0/status/1", mayRefuse=True)
    lst("a status list on a port past 65535", "https://example.com:65536/status/1", freeWords=True)
    lst(
        "a status list on a port that is not a number",
        "https://example.com:http/status/1",
        freeWords=True,
    )
    lst("a status list with a space in its path", "https://example.com/a b", freeWords=True)
    lst(
        "a status list with a letter outside ASCII in its path",
        "https://example.com/lïst",
        freeWords=True,
    )
    lst(
        "a status list with a control character in its path",
        "https://example.com/a\x01b",
        freeWords=True,
    )
    lst("a status list that is no URL", "status list")
    lst("a status list with an @ in its path", "https://example.com/a@b")
    lst("a status list with a query right after the host", "https://example.com?list=1")
    lst("a status list with a fragment right after the host", "https://example.com#x")
    lst("a status list the hosts list", "https://example.com/status/1", hosts=["example.com"])
    lst(
        "a status list the hosts list names on port 443",
        "https://example.com/status/1",
        hosts=["example.com:443"],
    )
    lst(
        "a status list on another port than the hosts list",
        "https://example.com:8443/s",
        hosts=["example.com"],
    )
    lst(
        "a status list the hosts list does not name",
        "https://example.com/status/1",
        hosts=["other.example"],
    )
    lst(
        "a status list over http with a hosts list",
        "http://example.com/status/1",
        hosts=["example.com"],
    )
    return out


def build_urls() -> Dict[str, Any]:
    cases = url_cases()
    for case in cases:
        case["expect"] = python_url(case)
    return {
        "description": "What is fetched for a DID or a status list, and how. See README.md.",
        "lookedUp": LOOKED_UP,
        "limits": LIMITS,
        "cases": cases,
    }


# -- what comes back ------------------------------------------------------------------------


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def bytes_of(parts: List[Dict[str, Any]]) -> bytes:
    """The bytes a case's ``parts`` stand for, one after the other: each part
    is the bytes in ``b64``, ``count`` times over (once when there is no
    ``count``)."""
    out = bytearray()
    for part in parts:
        out += base64.b64decode(part["b64"]) * part.get("count", 1)
    return bytes(out)


def _shown(what: str, raw: bytes) -> Dict[str, Any]:
    """A body: its bytes when short, else its length and SHA-256."""
    if len(raw) <= 1024:
        return {"bodyB64": _b64(raw)} if what == "body" else {"text": raw.decode("utf-8")}
    return {f"{what}Length": len(raw), f"{what}Sha256": hashlib.sha256(raw).hexdigest()}


def _parts(*pieces: Any) -> List[Dict[str, Any]]:
    """Parts from text or bytes, or ``(text, count)`` for text said many times."""
    out: List[Dict[str, Any]] = []
    for piece in pieces:
        piece, count = piece if isinstance(piece, tuple) else (piece, 1)
        raw = piece if isinstance(piece, bytes) else piece.encode()
        out.append({"b64": _b64(raw), **({"count": count} if count != 1 else {})})
    return out


_LARGER = re.compile(r"response from \S+ is larger than (\d+) bytes")
_STATUS = re.compile(r"HTTP (\d{3}) from \S+(: redirects are not followed)?")


def python_answer(case: Dict[str, Any]) -> Dict[str, Any]:
    """What Python makes of ``case``'s bytes, and whether it needed the end of
    the connection to say so."""
    kind = case["kind"]
    raw = bytes_of(case["parts"])

    def once(ended: bool) -> Dict[str, Any]:
        got = fetch(URL_OF[kind], kind, raw, ended)
        if "more" in got:
            return {"more": True}
        if "body" in got:
            return {"status": 200, **_shown("body", got["body"])}
        text = got["refusal"]
        status = _STATUS.fullmatch(text)
        if status:
            return {"status": int(status.group(1))}
        larger = _LARGER.fullmatch(text)
        if larger:
            text = f"the document is larger than {larger.group(1)} bytes"
        return {"refusal": text}

    expect = once(True)
    return {"expect": expect, "beforeEnd": "more" if "more" in once(False) else "same"}


def python_body(case: Dict[str, Any]) -> Dict[str, Any]:
    """What Python makes of a body of 200 for ``case["kind"]``."""
    from vouch.did import web as did_web
    from vouch.net import fetch as net_fetch

    body = bytes_of(case["parts"])
    try:
        if case["kind"] == "document":
            did_web._parse_document(body)
        else:
            net_fetch._parse_body(body)
    except (ValueError, net_fetch.StatusListFetchError) as e:
        return {"refusal": str(e)}
    return _shown("text", body)


def _long_headers() -> List[Any]:
    """Seventeen headers of about 1000 bytes each: more than 16 KiB together."""
    out: List[Any] = []
    for i in range(17):
        out += [f"X-{i:02d}: ", ("a", 1000), "\r\n"]
    return out


def answer_cases() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    ok = "HTTP/1.1 200 OK\r\n"

    def add(name: str, *pieces: Any, kind: str = "document", **more: Any) -> None:
        out.append({"name": name, "kind": kind, "parts": _parts(*pieces), **more})

    add("a body by its length", ok, "Content-Length: 2\r\n\r\n{}")
    add("HTTP/1.0", "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n{}")
    add("a status line with no reason", "HTTP/1.1 200\r\nContent-Length: 2\r\n\r\n{}")
    add("a status line with any reason", "HTTP/1.1 200 Fine \x01\r\nContent-Length: 2\r\n\r\n{}")
    add("header names in any case", ok, "cOnTeNt-LeNgTh: 2\r\n\r\n{}")
    add("a header with no space after the colon", ok, "Content-Length:2\r\n\r\n{}")
    add("a header value with spaces around it", ok, "Content-Length:   2  \r\n\r\n{}")
    add(
        "other headers are passed over", ok, "Server: x\r\nX-Y: \xff\r\nContent-Length: 2\r\n\r\n{}"
    )
    add("a body up to the end of the connection", ok, "\r\n{}")
    add("an empty body by its length", ok, "Content-Length: 0\r\n\r\n")
    add("an empty body up to the end", ok, "\r\n")
    add("bytes after the body are passed over", ok, "Content-Length: 2\r\n\r\n{}extra")
    add("a body in chunks", ok, "Transfer-Encoding: chunked\r\n\r\n1\r\n{\r\n1\r\n}\r\n0\r\n\r\n")
    add(
        "a chunked encoding in capitals",
        ok,
        "Transfer-Encoding: CHUNKED\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
    )
    add(
        "a chunk size in hex", ok, "Transfer-Encoding: chunked\r\n\r\nA\r\n[1,2,3,4]\n\r\n0\r\n\r\n"
    )
    add(
        "a chunk with an extension",
        ok,
        "Transfer-Encoding: chunked\r\n\r\n2;x=y\r\n{}\r\n0\r\n\r\n",
    )
    add(
        "chunks with trailers",
        ok,
        "Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\nX-T: 1\r\n\r\n",
    )
    add(
        "a chunk size of eight digits",
        ok,
        "Transfer-Encoding: chunked\r\n\r\n00000002\r\n{}\r\n0\r\n\r\n",
    )
    add("a body that is not JSON is still a body", ok, "Content-Length: 3\r\n\r\nabc")
    add("a body that is not UTF-8 is still a body", ok, "Content-Length: 2\r\n\r\n", b"\xff\xfe")
    add(
        "a body of exactly the limit by its length",
        ok,
        f"Content-Length: {MiB}\r\n\r\n",
        (" ", MiB),
    )
    add("a body of exactly the limit up to the end", ok, "\r\n", (" ", MiB))
    add(
        "a body of exactly the limit in chunks",
        ok,
        f"Transfer-Encoding: chunked\r\n\r\n{MiB:x}\r\n",
        (" ", MiB),
        "\r\n0\r\n\r\n",
    )
    add(
        "a status list of exactly its limit",
        ok,
        f"Content-Length: {5 * MiB}\r\n\r\n",
        (" ", 5 * MiB),
        kind="statusList",
    )
    add("a log by its length", ok, "Content-Length: 3\r\n\r\n{}\n", kind="log")
    add(
        "a log in chunks",
        ok,
        "Transfer-Encoding: chunked\r\n\r\n3\r\n{}\n\r\n0\r\n\r\n",
        kind="log",
    )
    add(
        "a status list in chunks",
        ok,
        "Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
        kind="statusList",
    )
    # A log or a status list must say where it ends, so one cut short by a
    # dropped connection cannot pass as whole.
    add("a log up to the end of the connection", ok, "\r\n{}\n", kind="log")
    add("a status list up to the end of the connection", ok, "\r\n{}", kind="statusList")

    add("not found", "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
    add("gone", "HTTP/1.1 410 Gone\r\n\r\n", kind="log")
    add("a server error", "HTTP/1.1 500 Oops\r\n\r\n")
    add("no content", "HTTP/1.1 204 No Content\r\n\r\n")
    add("a redirect is not followed", "HTTP/1.1 302 Found\r\nLocation: https://e.example/\r\n\r\n")
    add(
        "a permanent redirect is not followed",
        "HTTP/1.1 308 Permanent Redirect\r\nLocation: /x\r\n\r\n",
        kind="statusList",
    )
    add("a redirect without a place to go", "HTTP/1.1 301 Moved\r\n\r\n")
    add(
        "an answer to a status list that is not found",
        "HTTP/1.1 404 Not Found\r\n\r\n",
        kind="statusList",
    )
    add(
        "a status that is not 200 with a broken body",
        "HTTP/1.1 404 Not Found\r\nContent-Length: zz\r\n\r\n",
    )

    add("not HTTP", "SSH-2.0-OpenSSH\r\n\r\n")
    add("HTTP/2 written as text", "HTTP/2 200 OK\r\nContent-Length: 2\r\n\r\n{}")
    add("HTTP/1.2", "HTTP/1.2 200 OK\r\nContent-Length: 2\r\n\r\n{}")
    add("a status of two digits", "HTTP/1.1 20 OK\r\nContent-Length: 2\r\n\r\n{}")
    add("a status of four digits", "HTTP/1.1 2000 OK\r\nContent-Length: 2\r\n\r\n{}")
    add("a status with no space before the reason", "HTTP/1.1 200OK\r\nContent-Length: 2\r\n\r\n{}")
    add("a status line in lower case", "http/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
    add("lines that end in a bare line feed", "HTTP/1.1 200 OK\nContent-Length: 2\n\n{}")
    add("a header with no colon", ok, "Content-Length 2\r\n\r\n{}")
    add("a header name with a space", ok, "Content Length: 2\r\n\r\n{}")
    add("a header name with a space before the colon", ok, "Content-Length : 2\r\n\r\n{}")
    add(
        "a header that folds onto the next line",
        ok,
        "X-A: 1\r\n  more\r\nContent-Length: 2\r\n\r\n{}",
    )
    add("an empty header name", ok, ": x\r\nContent-Length: 2\r\n\r\n{}")
    add("the length given twice", ok, "Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}")
    add(
        "the transfer encoding given twice",
        ok,
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
    )
    add(
        "a length and chunks together",
        ok,
        "Content-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
    )
    add("a transfer encoding that is not chunked", ok, "Transfer-Encoding: gzip\r\n\r\n{}")
    add(
        "two transfer encodings in one header",
        ok,
        "Transfer-Encoding: gzip, chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
    )
    add("a length that is not a number", ok, "Content-Length: two\r\n\r\n{}")
    add("a length with a sign", ok, "Content-Length: +2\r\n\r\n{}")
    add("a length of two numbers", ok, "Content-Length: 2, 2\r\n\r\n{}")
    add("a length of thirteen digits", ok, "Content-Length: 0000000000002\r\n\r\n{}")
    add("a length past the limit", ok, f"Content-Length: {MiB + 1}\r\n\r\n{{}}")
    add(
        "a status list length past its limit",
        ok,
        f"Content-Length: {5 * MiB + 1}\r\n\r\n",
        kind="statusList",
    )
    add("a body shorter than its length", ok, "Content-Length: 5\r\n\r\n{}")
    add(
        "a chunk size that is not hex",
        ok,
        "Transfer-Encoding: chunked\r\n\r\nzz\r\n{}\r\n0\r\n\r\n",
    )
    add(
        "a chunk size of nine digits",
        ok,
        "Transfer-Encoding: chunked\r\n\r\n000000002\r\n{}\r\n0\r\n\r\n",
    )
    add("a chunk size with a sign", ok, "Transfer-Encoding: chunked\r\n\r\n+2\r\n{}\r\n0\r\n\r\n")
    add("a chunk without its line end", ok, "Transfer-Encoding: chunked\r\n\r\n2\r\n{}0\r\n\r\n")
    add("chunks that stop before the last one", ok, "Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n")
    add(
        "chunks past the limit",
        ok,
        f"Transfer-Encoding: chunked\r\n\r\n{MiB:x}\r\n",
        (" ", MiB),
        "\r\n1\r\nx\r\n0\r\n\r\n",
    )
    add("a body up to the end past the limit", ok, "\r\n", (" ", MiB + 1))
    add("a status line that is too long", "HTTP/1.1 200 ", ("a", 16 * 1024), "\r\n\r\n")
    add("headers that are too long together", ok, *_long_headers(), "Content-Length: 2\r\n\r\n{}")
    # 15 bytes of status line, the header and its line end, 19 for the length
    # and its line end, and 2 for the empty line: 16 KiB in all.
    add(
        "headers of exactly 16 KiB",
        ok,
        "X-A: ",
        ("a", 16 * 1024 - 43),
        "\r\n",
        "Content-Length: 2\r\n\r\n{}",
    )
    add(
        "headers one byte past 16 KiB",
        ok,
        "X-A: ",
        ("a", 16 * 1024 - 42),
        "\r\n",
        "Content-Length: 2\r\n\r\n{}",
    )
    add(
        "a chunk size line that is too long",
        ok,
        "Transfer-Encoding: chunked\r\n\r\n2;",
        ("a", 1024),
        "\r\n{}\r\n0\r\n\r\n",
    )
    add(
        "trailers that are too long",
        ok,
        "Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n",
        *_long_headers(),
        "\r\n",
    )
    add("an answer that ends in its headers", ok, "Content-Length: 2\r\n")
    add("an answer that ends in its status line", "HTTP/1.1 200")
    add("no answer at all")
    return out


def body_cases() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []

    def add(name: str, *pieces: Any, kind: str = "document", **more: Any) -> None:
        out.append({"name": name, "kind": kind, "parts": _parts(*pieces), **more})

    #: What Python takes and a stricter reader may refuse (README.md).
    loose = {"mayRefuse": True}
    for kind, most in (("document", 100_000), ("statusList", 10_000)):
        add(f"{kind}: an object", '{"id": "x", "a": [1, 2]}', kind=kind)
        # Python reads up to 512 levels. A reader may stop sooner, at 128.
        add(f"{kind}: nested 512 deep", ('{"a":', 511), "{}", ("}", 511), kind=kind, **loose)
        add(f"{kind}: nested 513 deep", ('{"a":', 512), "{}", ("}", 512), kind=kind)
        add(f"{kind}: brackets inside text do not count", '{"a": "', ("[", 600), '"}', kind=kind)
        add(
            f"{kind}: an escaped quote inside text",
            '{"a": "\\"[[", "b": ',
            ("[", 511),
            ("]", 511),
            "}",
            kind=kind,
            **loose,
        )
        add(f"{kind}: not UTF-8", b'{"a": "\xff"}', kind=kind)
        add(f"{kind}: a byte-order mark", b'\xef\xbb\xbf{"a": 1}', kind=kind)
        add(f"{kind}: not JSON", "{a: 1}", kind=kind)
        add(f"{kind}: empty", "", kind=kind)
        add(f"{kind}: something after the JSON", '{"a": 1} x', kind=kind)
        add(f"{kind}: spaces around the JSON", ' \n{"a": 1}\t ', kind=kind)
        add(
            f"{kind}: a member name given twice",
            '{"a": 1, "a": 2}',
            kind=kind,
            **(loose if kind == "statusList" else {}),
        )
        add(f"{kind}: a list", "[1, 2]", kind=kind, **(loose if kind == "document" else {}))
        add(f"{kind}: NaN", '{"a": NaN}', kind=kind, **loose)
        add(f"{kind}: a lone surrogate", '{"a": "\\ud800"}', kind=kind, **loose)
        # One { and one [ and a comma between each two numbers: values counted
        # before the text is read.
        add(f"{kind}: {most} values", '{"a": [', ("0,", most - 2), "0]}", kind=kind)
        add(f"{kind}: more than {most} values", '{"a": [', ("0,", most - 1), "0]}", kind=kind)
        add(f"{kind}: commas inside text count", '{"a": "', (",", most + 1), '"}', kind=kind)
    return out


def build_answers() -> Dict[str, Any]:
    answers = answer_cases()
    for case in answers:
        case.update(python_answer(case))
    bodies = body_cases()
    for case in bodies:
        case["expect"] = python_body(case)
    return {
        "description": "What is made of the bytes a fetch gets back. See README.md.",
        "limits": LIMITS,
        "url": URL_OF,
        "answers": answers,
        "bodies": bodies,
    }


def build() -> Dict[str, Dict[str, Any]]:
    out = {
        "addresses.json": build_addresses(),
        "urls.json": build_urls(),
        "answers.json": build_answers(),
    }
    for vector in out.values():
        for key in ("cases", "answers", "bodies"):
            names = [case["name"] for case in vector.get(key, [])]
            assert len(names) == len(set(names)), f"two cases share a name in {key}"
    return out


def text_of(vector: Dict[str, Any]) -> str:
    return json.dumps(vector, indent=1, ensure_ascii=False) + "\n"


def main() -> int:
    made = build()
    stale = []
    for name, vector in made.items():
        path = HERE / name
        if "--check" in sys.argv:
            if path.read_text(encoding="utf-8") != text_of(vector):
                stale.append(name)
        else:
            path.write_text(text_of(vector), encoding="utf-8")
            print(f"wrote {path}")
    if stale:
        print(f"out of date: {', '.join(stale)}: run this script again", file=sys.stderr)
        return 1
    if "--check" in sys.argv:
        print(f"{', '.join(made)} are up to date")
    return 0


if __name__ == "__main__":
    sys.exit(main())
