"""The command-line flags of `vouch validator`.

Kept apart from vouch.servers.validator.server so that `vouch --help` and every other
command work without the [validator] extra (FastAPI), which only the validator
itself needs.
"""

from typing import Any

DEFAULT_VALIDATOR_PORT = 8088
VALIDATOR_HOST_ENV = "VOUCH_VALIDATOR_HOST"
VALIDATOR_PORT_ENV = "VOUCH_VALIDATOR_PORT"
VALIDATOR_REVOKE_TOKEN_ENV = "VOUCH_VALIDATOR_REVOKE_TOKEN"
VALIDATOR_DATA_DIR_ENV = "VOUCH_VALIDATOR_DATA_DIR"


def _port(value: str) -> int:
    try:
        port = int(value)
    except ValueError:
        port = -1
    if not 0 < port < 65536:
        raise ValueError(f"not a port: {value!r}")
    return port


def add_arguments(parser: Any) -> None:
    """The flags of `vouch validator`."""
    import os

    env = os.environ
    parser.add_argument(
        "--did",
        help="The validator's own DID, from the keystore. Optional when the keystore holds "
        "exactly one identity",
    )
    parser.add_argument("--key", help="Path to the validator's key file, in place of the keystore")
    parser.add_argument(
        "--dev",
        action="store_true",
        help="Use a random validator key for this run only. Needs --did, for example "
        "--dev --did did:web:localhost",
    )
    parser.add_argument(
        "--create-identity",
        dest="create_identity",
        action="store_true",
        help="When the keystore is empty, make a did:key identity there and keep it. Locked "
        "with VOUCH_KEY_PASSPHRASE when that is set",
    )
    parser.add_argument(
        "--policy",
        metavar="FILE",
        help="The policy file (default: VOUCH_POLICY, else ./vouch-policy.json). Its "
        "heartbeat.validator section says which agents are accepted, how often they beat, "
        "how long vouchers last and whether heartbeats must name this validator; "
        "network.allowedHosts says which Host names it answers to",
    )
    parser.add_argument(
        "--host",
        default=env.get(VALIDATOR_HOST_ENV, "127.0.0.1"),
        help="Address to listen on (or set VOUCH_VALIDATOR_HOST). Agents on other machines "
        "need 0.0.0.0. The validator speaks plain HTTP: put a TLS proxy in front of it for "
        "any network use. On this machine only (the default), it answers only requests "
        "whose Host names this machine",
    )
    parser.add_argument(
        "--port",
        type=_port,
        default=_port(env.get(VALIDATOR_PORT_ENV) or str(DEFAULT_VALIDATOR_PORT)),
        help="HTTP port (or set VOUCH_VALIDATOR_PORT)",
    )
    parser.add_argument(
        "--trusted-authority",
        dest="trusted_authorities",
        action="append",
        default=[],
        help="An authority whose AuthorityState this validator takes, as DID=KEY (a "
        "Multikey), or a did:key DID alone (repeat for several). A state counts only when "
        "it verifies under the key of the DID it names as its issuer; its digest, epoch, "
        "status and issuer then go into the voucher. Give every quorum member the same "
        "list",
    )
    parser.add_argument(
        "--max-authority-state-seconds",
        dest="max_authority_state_seconds",
        type=int,
        default=3600,
        help="The longest lifetime (validUntil minus validFrom) of an AuthorityState this "
        "validator takes",
    )
    parser.add_argument(
        "--session-lineage",
        dest="session_lineage",
        choices=("off", "report", "enforce"),
        default="report",
        help="Session lineage: each new session names the one it follows. report (the "
        "default for this release) records and reports problems without refusing; enforce "
        "refuses a session that does not follow the agent's chain head, supersedes the "
        "head it follows, and freezes an agent whose key opened two sessions after the "
        "same one",
    )
    parser.add_argument(
        "--lapse-requires-reset",
        dest="lapse_requires_reset",
        action="store_true",
        help="Refuse a new session that follows a lapsed one until POST /reset clears the "
        "lapsed session (off by default: a lapse is no sign of a copy). Works with "
        "--session-lineage enforce. A session quiet for too long counts as lapsed, also "
        "after a restart. When the room for agents you did not list is full of lapsed "
        "sessions, new agents you did not list are turned away (listed agents never are): "
        'clear them all with POST /reset {"unlisted_lapsed": true}, or list the agents you '
        "trust in heartbeat.validator.agents",
    )
    parser.add_argument(
        "--data-dir",
        dest="data_dir",
        default=env.get(VALIDATOR_DATA_DIR_ENV) or None,
        help="Folder where revocations made with POST /revoke, session lineage (chain "
        "heads and freezes) and authority records are kept, so a restart keeps "
        "them (default: ~/.vouch/validator). Each validator needs its own, and replicas do "
        "not share revocations: a folder another running validator holds, one other users "
        "can change, or one this user cannot write to is refused. Keep it on a local disk "
        f"(or set {VALIDATOR_DATA_DIR_ENV})",
    )


__all__ = [
    "DEFAULT_VALIDATOR_PORT",
    "VALIDATOR_DATA_DIR_ENV",
    "VALIDATOR_HOST_ENV",
    "VALIDATOR_PORT_ENV",
    "VALIDATOR_REVOKE_TOKEN_ENV",
    "add_arguments",
]
