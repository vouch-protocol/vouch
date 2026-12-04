"""
The heartbeat validator HTTP server (``vouch validator``,
``pip install "vouch-protocol[validator]"``).

`vouch.servers.validator.flags` parses the command line without FastAPI, so
``vouch validator --help`` works without the extra; the server itself is
`vouch.servers.validator.server`.
"""
