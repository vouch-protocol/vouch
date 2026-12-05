"""
The signing sidecar, from Python.

The sidecar is one program, the Go ``vouch-sidecar`` binary. ``vouch sidecar``
finds it (when there is none, it downloads the release binary, checked against
the hash this package pins for it and the release's SHA256SUMS) and runs it
with the flags it was given (`launcher`), and `SidecarClient` asks a running
sidecar to sign (`client`).
"""

from vouch.servers.sidecar.client import DEFAULT_URL, SidecarClient, SidecarError, delegation_links
from vouch.servers.sidecar.launcher import (
    BINARY_ENV,
    BinaryNotFound,
    DownloadRefused,
    find_binary,
    main,
)

__all__ = [
    "BINARY_ENV",
    "DEFAULT_URL",
    "BinaryNotFound",
    "DownloadRefused",
    "SidecarClient",
    "SidecarError",
    "delegation_links",
    "find_binary",
    "main",
]
