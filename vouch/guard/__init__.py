"""The receiving side: one guard engine and thin adapters.

``Guard(policy).check(credential, call)`` decides whether one call may run.
The adapters find the credential, build the :class:`Call`, and turn a
refusal into what their framework expects:

- ``vouch.guard.require`` / ``require_all``: plain functions;
- ``vouch.guard.mcp``: MCP servers (``FastMCP``, ``guard_server``);
- ``vouch.guard.fastapi``: FastAPI and Starlette routes (``RouteGuard``);
- ``vouch.guard.hasura``: the Hasura auth webhook (``HasuraWebhook``);
- ``vouch.guard.a2a``: A2A agent cards (``check_agent_card``);
- ``vouch.guard.openai``: OpenAI tool calls (``check_tool_call``).

Every refusal also carries ``help`` (``Decision.help``, ``Refused.help``, the
last key of the MCP and HTTP refusal JSON): what the caller can do next, in one
or two plain sentences. A refused chain of grants, or a credential used again,
also carries ``code``: one fixed word a program can match on, the same in every
language.

Importing this package loads no framework; each adapter imports its own when
it is first imported.
"""

from __future__ import annotations

from vouch.exceptions import PolicyError, Refused
from vouch.policy import Policy, load_policy

from vouch.guard._engine import REASONS, Call, Decision, Guard
from vouch.guard._epochs import GRANT_EPOCH_KEY
from vouch.guard._freshness import AuthorityFacts, AuthoritySource
from vouch.guard._resource import (
    BODY_BOUND_METHODS,
    CREDENTIAL_ARG,
    CREDENTIAL_META_KEY,
    LIVE_PASS_META_KEY,
    SESSION_PROOF_HEADER,
    SESSION_PROOF_META_KEY,
    call_resource,
    http_resource,
)
from vouch.guard.function import current_passport, incoming_credential, require, require_all

__all__ = [
    "Guard",
    "Call",
    "Decision",
    "Policy",
    "PolicyError",
    "Refused",
    "AuthorityFacts",
    "AuthoritySource",
    "GRANT_EPOCH_KEY",
    "load_policy",
    "require",
    "require_all",
    "current_passport",
    "incoming_credential",
    "call_resource",
    "http_resource",
    "CREDENTIAL_ARG",
    "CREDENTIAL_META_KEY",
    "LIVE_PASS_META_KEY",
    "SESSION_PROOF_META_KEY",
    "SESSION_PROOF_HEADER",
    "BODY_BOUND_METHODS",
    "REASONS",
]
