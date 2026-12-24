# SPDX-License-Identifier: Apache-2.0
"""Which hosts a policy lets a look-up go to (``network.fetchHosts``)."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Collection, Container, Optional, Tuple
from urllib.parse import urlsplit


def is_loopback_host(host: str) -> bool:
    """True when ``host`` only accepts connections from this machine."""
    if host.lower() == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    # ::ffff:127.0.0.1 is 127.0.0.1. Whether CPython says so on its own
    # depends on its patch level, so the IPv4 address is checked instead.
    mapped = getattr(address, "ipv4_mapped", None)
    return (address if mapped is None else mapped).is_loopback


def did_host(did: Any, pinned: Container[str] = ()) -> Optional[str]:
    """The host a did:web document or did:webvh log is fetched from, lower
    case, or None for any other DID and for a pinned one."""
    if not isinstance(did, str) or did in pinned:
        return None
    if did.startswith("did:webvh:"):
        from vouch.did import webvh as did_webvh

        try:
            parsed = did_webvh.parse_did_webvh(did)
        except ValueError:
            return None
        host = parsed.host if parsed.port is None else f"{parsed.host}:{parsed.port}"
        return host.lower()
    if not did.startswith("did:web:"):
        return None
    from vouch.did import web as did_web

    try:
        return did_web.extract_domain_from_did_web(did).lower()
    except Exception:  # noqa: BLE001 - not a did:web the verifier would fetch
        return None


def host_listed(host: str, hosts: Container[str]) -> bool:
    """True when ``host`` (lower case, with its port when it has one) is in
    ``network.fetchHosts`` exactly. A name with no port and the same name on
    port 443 are one host; a subdomain or any other port is a different one."""
    if host in hosts:
        return True
    if host.endswith(":443"):
        return host[: -len(":443")] in hosts
    return f"{host}:443" in hosts


def as_hosts(hosts: Any) -> Tuple[str, ...]:
    """Hosts a caller names, as a policy keeps them: lower case, and one name
    given as text is one host."""
    return tuple(host.lower() for host in ((hosts,) if isinstance(hosts, str) else hosts or ()))


def in_both(hosts: Collection[str], others: Collection[str]) -> Collection[str]:
    """The hosts that two such settings both let a look-up go to. An empty
    setting names none because it allows any."""
    if not hosts or not others:
        return hosts or others
    return tuple(host for host in hosts if host_listed(host, others)) or ("",)  # no host at all


def check_did(did: str, hosts: Container[str]) -> None:
    """Refuse a DID whose document is on no host in ``hosts``.

    Raises:
      ValueError: it is not.
    """
    host = did_host(did)
    if host is None or not host_listed(host, hosts):
        raise ValueError("the DID document host is not in network.fetchHosts")


#: https, then a host with no user name, no backslash and no blank in it: what
#: every URL reader takes for the same host.
_PLAIN_HTTPS = re.compile(r"https://[^/?#@\\\s]+(?:[/?#]|\Z)", re.IGNORECASE)


def check_plain_https(url: str) -> None:
    """Refuse a status list address that is not https, or that holds a user name.

    Raises:
      ValueError: it is one of those.
    """
    if not isinstance(url, str) or not _PLAIN_HTTPS.match(url):
        raise ValueError("a status list URL is https with no user name or password")


def check_list_url(url: str, hosts: Container[str]) -> None:
    """Refuse a status list on no host in ``hosts``.

    Raises:
      ValueError: it is not, or the URL is not https, or holds a user name.
    """
    check_plain_https(url)
    not_listed = "the status list host is not in network.fetchHosts"
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if parts.port is not None:
            host = f"{host}:{parts.port}"
    except ValueError:  # its message holds the caller's own words
        raise ValueError(not_listed) from None
    if not host_listed(host, hosts):
        raise ValueError(not_listed)
