"""
The heartbeat vitals service HTTP server (``vouch vitals``,
``pip install "vouch-protocol[vitals]"``).

`vouch.servers.vitals.flags` parses the command line without FastAPI, so
``vouch vitals --help`` works without the extra; the server itself is
`vouch.servers.vitals.server`.
"""
