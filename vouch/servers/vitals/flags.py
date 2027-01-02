"""The command-line flags of `vouch vitals`.

Kept apart from vouch.servers.vitals.server so that `vouch --help` and every other
command work without the [vitals] extra (FastAPI), which only the vitals service
itself needs.
"""

import argparse
from typing import Any

DEFAULT_VITALS_PORT = 8088
VITALS_HOST_ENV = "VOUCH_VITALS_HOST"
VITALS_PORT_ENV = "VOUCH_VITALS_PORT"
VITALS_REVOKE_TOKEN_ENV = "VOUCH_VITALS_REVOKE_TOKEN"
VITALS_DATA_DIR_ENV = "VOUCH_VITALS_DATA_DIR"
VITALS_COUNT_TOKEN_ENV = "VOUCH_VITALS_COUNT_TOKEN"


def _port(value: str) -> int:
    try:
        port = int(value)
    except ValueError:
        port = -1
    if not 0 < port < 65536:
        raise ValueError(f"not a port: {value!r}")
    return port


def add_arguments(parser: Any) -> None:
    """The flags of `vouch vitals`."""
    import os

    env = os.environ
    parser.add_argument(
        "--did",
        help="The vitals service's own DID, from the keystore. Optional when the keystore holds "
        "exactly one identity",
    )
    parser.add_argument(
        "--key", help="Path to the vitals service's key file, in place of the keystore"
    )
    parser.add_argument(
        "--dev",
        action="store_true",
        help="Use a random vitals service key for this run only. Needs --did, for example "
        "--dev --did did:web:localhost",
    )
    parser.add_argument(
        "--create-identity",
        dest="create_identity",
        action="store_true",
        help="When the keystore is empty, make a did:key identity there and keep it. Locked "
        "with VOUCH_KEY_PASSPHRASE when that is set, else by the OS vault",
    )
    parser.add_argument(
        "--no-passphrase",
        dest="no_passphrase",
        action="store_true",
        help="With --create-identity, keep the new identity with no lock at all, for a "
        "container with no OS vault (the heartbeat image sets it). VOUCH_KEY_PASSPHRASE "
        "still locks it when that is set",
    )
    parser.add_argument(
        "--policy",
        metavar="FILE",
        help="The policy file (default: VOUCH_POLICY, else ./vouch-policy.json). Its "
        "heartbeat.vitalsService section says which agents are accepted, how often they beat, "
        "how long live passes last and whether heartbeats must name this vitals service; "
        "network.allowedHosts says which Host names it answers to",
    )
    parser.add_argument(
        "--host",
        default=env.get(VITALS_HOST_ENV, "127.0.0.1"),
        help="Address to listen on (or set VOUCH_VITALS_HOST). Agents on other machines "
        "need 0.0.0.0. The vitals service speaks plain HTTP: put a TLS proxy in front of it for "
        "any network use. On this machine only (the default), it answers only requests "
        "whose Host names this machine",
    )
    parser.add_argument(
        "--port",
        type=_port,
        default=_port(env.get(VITALS_PORT_ENV) or str(DEFAULT_VITALS_PORT)),
        help="HTTP port (or set VOUCH_VITALS_PORT)",
    )
    parser.add_argument(
        "--trusted-authority",
        dest="trusted_authorities",
        action="append",
        default=[],
        help="An authority whose AuthorityState this vitals service takes, as DID=KEY (a "
        "Multikey), or a did:key DID alone (repeat for several). A state counts only when "
        "it verifies under the keys of the DID it names as its issuer (give the ML-DSA one "
        "with --mldsa-key); its digest, epoch, status and issuer then go into the live pass. Give every quorum member the same "
        "list",
    )
    parser.add_argument(
        "--require-post-quantum-states",
        dest="require_post_quantum_states",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Take an AuthorityState only when it carries both signatures, Ed25519 and ML-DSA "
        "(on by default; give each authority's ML-DSA key with --mldsa-key). Use "
        "--no-require-post-quantum-states for an authority on an older version, which signs with one",
    )
    parser.add_argument(
        "--require-post-quantum",
        dest="require_post_quantum",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Take a heartbeat or a reported try only when it carries both signatures, Ed25519 and ML-DSA (on by "
        "default; give each did:key agent's ML-DSA key with --mldsa-key). Use "
        "--no-require-post-quantum for agents on an older version, which sign with one",
    )
    parser.add_argument(
        "--post-quantum-passes",
        dest="post_quantum_passes",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Sign live passes and count answers with both keys, Ed25519 and ML-DSA (on by default). Use "
        "--no-post-quantum-passes for guards on an older version, or for a key with no ML-DSA "
        "key beside it, such as one in VOUCH_KEY",
    )
    parser.add_argument(
        "--post-quantum-logs",
        dest="post_quantum_logs",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="With --counter, sign the logs kept in the data folder with both keys, Ed25519 "
        "and ML-DSA (on by default). Use --no-post-quantum-logs for a key with no ML-DSA key "
        "beside it, such as one in VOUCH_KEY",
    )
    parser.add_argument(
        "--require-post-quantum-logs",
        dest="require_post_quantum_logs",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="With --counter, read a log only when it carries both signatures (on by default). "
        "Start once with --no-require-post-quantum-logs for logs made with an older version: they are "
        "signed again with both",
    )
    parser.add_argument(
        "--max-authority-state-seconds",
        dest="max_authority_state_seconds",
        type=int,
        default=3600,
        help="The longest lifetime (validUntil minus validFrom) of an AuthorityState this "
        "vitals service takes",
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
        "trust in heartbeat.vitalsService.agents",
    )
    parser.add_argument(
        "--counter",
        action="store_true",
        help="Count job card calls for guards on other servers (POST /count), in one store "
        "kept in the data folder, so the whole family of agents shares one set of limits. "
        "The store id it prints at start goes in the card's countedAt.store. Only cards "
        "signed by a --trusted-authority are counted. Listening beyond this machine needs "
        f"{VITALS_COUNT_TOKEN_ENV}, which each guard sends as a bearer token",
    )
    parser.add_argument(
        "--mldsa-key",
        dest="mldsa_keys",
        action="append",
        default=[],
        metavar="DID=KEY",
        help="The ML-DSA public key of an agent or of a --trusted-authority (repeat for "
        "several). An agent's checks the second signature of its heartbeats: a did:web agent's "
        "is read from its DID document, and a did:key agent's is given here. An authority's checks "
        "the second signature of its AuthorityStates. With --counter it is also "
        "the key of a job card owner counted here: a did:key names its Ed25519 key alone; with "
        "this pin, that owner's cards, yeses, stops and reads must carry an ML-DSA proof under "
        "this key. The owner prints it with vouch whoami --mldsa-key. Calls under a card are "
        "counted only for an owner pinned this way",
    )
    parser.add_argument(
        "--data-dir",
        dest="data_dir",
        default=env.get(VITALS_DATA_DIR_ENV) or None,
        help="Folder where revocations made with POST /revoke, session lineage (chain "
        "heads and freezes) and authority records are kept, so a restart keeps "
        "them (default: ~/.vouch/vitals). Each vitals service needs its own, and replicas do "
        "not share revocations: a folder another running vitals service holds, one other users "
        "can change, or one this user cannot write to is refused. Keep it on a local disk "
        f"(or set {VITALS_DATA_DIR_ENV})",
    )


__all__ = [
    "DEFAULT_VITALS_PORT",
    "VITALS_COUNT_TOKEN_ENV",
    "VITALS_DATA_DIR_ENV",
    "VITALS_HOST_ENV",
    "VITALS_PORT_ENV",
    "VITALS_REVOKE_TOKEN_ENV",
    "add_arguments",
]
