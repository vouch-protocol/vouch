"""The command-line flags of `vouch validator`.

Kept apart from vouch.validator_server so that `vouch --help` and every other
command work without the [server] extra (FastAPI), which only the validator
itself needs.
"""

from typing import Any

DEFAULT_VALIDATOR_PORT = 8088
VALIDATOR_HOST_ENV = "VOUCH_VALIDATOR_HOST"
VALIDATOR_AGENTS_ENV = "VOUCH_VALIDATOR_AGENTS"
VALIDATOR_REVOKE_TOKEN_ENV = "VOUCH_VALIDATOR_REVOKE_TOKEN"
VALIDATOR_ACCEPT_ANY_ENV = "VOUCH_VALIDATOR_ACCEPT_ANY_DID_KEY"


def _env_flag(value: str) -> bool:
    return value.strip().lower() in ("1", "true", "yes", "on")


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
        "--dev", action="store_true", help="Use a random validator key for this run only"
    )
    parser.add_argument(
        "--create-identity",
        dest="create_identity",
        action="store_true",
        help="When the keystore is empty, make a did:key identity there and keep it. Locked "
        "with VOUCH_KEY_PASSPHRASE when that is set",
    )
    parser.add_argument(
        "--host",
        default=env.get(VALIDATOR_HOST_ENV, "127.0.0.1"),
        help="Address to listen on. Agents on other machines need 0.0.0.0",
    )
    parser.add_argument("--port", type=int, default=DEFAULT_VALIDATOR_PORT, help="HTTP port")
    parser.add_argument(
        "--agent",
        dest="agents",
        action="append",
        default=[a for a in env.get(VALIDATOR_AGENTS_ENV, "").replace(",", " ").split() if a],
        help="DID of an agent whose heartbeats this validator accepts (repeat for several). "
        "Without any, any did:key agent is accepted, which needs --accept-any-did-key unless "
        "--host is this machine only",
    )
    parser.add_argument(
        "--accept-any-did-key",
        dest="accept_any_did_key",
        action="store_true",
        default=_env_flag(env.get(VALIDATOR_ACCEPT_ANY_ENV, "")),
        help="Accept heartbeats from any did:key agent, also on an address other machines can "
        f"reach (or set {VALIDATOR_ACCEPT_ANY_ENV}=1)",
    )
    parser.add_argument(
        "--interval",
        default="60s",
        help="How often the agent sends a heartbeat, for example 60s",
    )
    parser.add_argument(
        "--max-missed",
        dest="max_missed",
        type=int,
        default=2,
        help="Heartbeats that may be missed before the session lapses",
    )
    parser.add_argument(
        "--voucher-validity",
        dest="voucher_validity",
        default="2m",
        help="How long each issued SessionVoucher lasts: at least the interval, and best a "
        "little longer",
    )


__all__ = [
    "DEFAULT_VALIDATOR_PORT",
    "VALIDATOR_ACCEPT_ANY_ENV",
    "VALIDATOR_AGENTS_ENV",
    "VALIDATOR_HOST_ENV",
    "VALIDATOR_REVOKE_TOKEN_ENV",
    "add_arguments",
]
