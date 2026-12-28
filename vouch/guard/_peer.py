"""The ``peer_certificate=`` setting, which every adapter checks the same way."""

from __future__ import annotations

import logging
from typing import Any

from vouch.guard._engine import Guard

logger = logging.getLogger("vouch.guard")


def check_peer_reader(guard: Guard, reader: Any) -> Any:
    """``peer_certificate=`` as it was given. A guard that checks workspaces
    and is told nothing about them refuses every call, so say so at start.

    Raises:
      TypeError: not a ``PeerCertificate``.
      ValueError: the guard checks no workspace, so what is read would be of
        no use, and a call would run whatever workspace it came from.
    """
    if reader is None:
        if guard.checks_workspace:
            logger.warning(
                "Vouch Protocol: the guard checks each caller's workspace (spiffe=), and nothing "
                "tells it which one a call came from, so it refuses every call. Add "
                'peer_certificate=PeerCertificate({"example.org": "workspaces-ca.pem"})'
            )
        return None
    if not callable(getattr(reader, "read_or_none", None)):
        raise TypeError(
            "peer_certificate= takes a vouch.identity.spiffe.PeerCertificate: "
            'PeerCertificate({"example.org": "workspaces-ca.pem"})'
        )
    if not guard.checks_workspace:
        raise ValueError(
            "peer_certificate= says which workspace a call comes from, and the guard does not "
            "check it. Say which workspace each agent may call from: "
            'guard=Guard(policy, spiffe=SpiffeBindings("bindings.json"))'
        )
    return reader
