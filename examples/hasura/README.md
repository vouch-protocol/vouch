# Hasura + Vouch Protocol Integration

> **Secure Your Data Layer for the Agentic Age**

[![Protected by Vouch](https://img.shields.io/badge/Protected_by-Vouch_Protocol-00C853?style=flat&logo=data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgd2lkdGg9IjI0IiBoZWlnaHQ9IjI0Ij48cGF0aCBmaWxsPSIjMDBDODUzIiBkPSJNMTIgMjBMMiA0aDRsNiAxMC41TDE4IDRoNEwxMiAyMHoiLz48L3N2Zz4=)](https://github.com/vouch-protocol/vouch)

---

## The Problem

AI agents accessing Hasura endpoints look like **generic API clients**. There's no way to verify:

- **Which agent** is making the request?
- **What intent** does the agent have?
- **Is this agent** authorized for this operation?

Standard JWTs only prove "someone logged in" - they don't bind **intent to identity**.

---

## The Solution

**Vouch Protocol** provides cryptographic identity for AI agents. Each agent:

1. **Signs every request** with their private key
2. **Includes intent** (what they're trying to do)
3. **Proves identity** via Ed25519 signatures

Hasura verifies via Auth Webhook before processing any GraphQL request.

```
[AI Agent] → [Sign with Vouch] → [Hasura Auth Webhook] → [Verify] → [GraphQL]
```

---

## Quick Start

### 1. Install

```bash
pip install "vouch-protocol[hasura]"
```

### 2. Write the policy and run the webhook

`vouch-policy.json` says who may call. This demo accepts any issuer whose signature verifies, which is for trying things out. For a real deployment list your agents under `trust.issuers` (or pin their keys under `trust.keys`):

```json
{
  "version": 1,
  "target": "hasura",
  "trust": { "allowAnyIssuer": true },
  "rules": [
    { "did": "*", "allow": [{ "action": "hasura.request", "resource": "**" }] }
  ]
}
```

`webhook.py` puts one guard over that policy and serves it at `/auth`:

```python
from vouch.guard.hasura import create_webhook_app

app = create_webhook_app(resource="http://localhost:8080/v1/graphql")
app.run(host="127.0.0.1", port=3000)
```

```bash
python examples/hasura/webhook.py     # port 3000
```

Agents sign for the action `hasura.request`, the policy's `target`, and the GraphQL endpoint as the resource. A credential is accepted once, so an agent signs a new one for every request. With several webhook replicas, share the memory of used credentials with `VOUCH_REPLAY_STORE=redis://...`.

### 3. Configure Hasura

```yaml
HASURA_GRAPHQL_AUTH_HOOK: http://localhost:3000/auth
HASURA_GRAPHQL_AUTH_HOOK_MODE: POST
```

With `POST`, Hasura hands the client's headers to the webhook in a JSON body, so
a large credential fits whatever header limit the webhook's server has. `GET`
works too.

A credential can be larger than 8 KB, for example under a job card. Hasura takes
1 MB of headers, but a proxy in front of it may stop at 8 KB. In nginx, set
`large_client_header_buffers 4 64k;`. The limits of other servers are in
[the size guide](../../docs/hybrid-pq-implementation-guide.md#how-big-a-call-is-and-where-it-has-to-fit).

---

## Docker Compose Demo

```bash
cd examples/hasura
docker-compose up
```

This starts:
- **Hasura** on `http://localhost:8080`
- **Vouch Webhook** on `http://localhost:3000`
- **PostgreSQL** as database

---

## How It Works

### Session Variables Returned

| Variable | Description |
|----------|-------------|
| `X-Hasura-Role` | Computed from the issuer's DID with the `RoleMapping` you write |
| `X-Hasura-User-Id` | Agent's DID |
| `X-Hasura-Vouch-Intent` | Hash of the stated intent |
| `X-Hasura-Vouch-Delegation-Depth` | If delegated, how many hops |

### Role Mapping

```
DID in did_roles           →  that role
Delegated agent            →  agent_delegated
Organisation or DID prefix →  that role
Otherwise                  →  agent_minimal
```

Every role comes from the mapping you write: exact DIDs, organisation DIDs and DID prefixes map to roles with `RoleMapping` (`did_roles`, `org_roles`, `org_prefix_roles`). A credential's `reputationScore` is the issuer's own claim, so it never picks a role and is not passed on to Hasura.

---

## Security Features

✅ **Replay Prevention** - Each credential can only be used once  
✅ **Revocation** - Pass `revocation_registry=` to the guard to block a compromised DID  
✅ **Delegation Chains** - Multi-agent workflows with audit trail  
✅ **Ed25519 Signatures** - Modern, fast, secure  

---

## Agent Example


`AgentIdentity` holds an identity and signs with it.

```python
import requests
import json
import vouch

agent = vouch.AgentIdentity(persist=False)  # a did:key identity, nothing to host

# Sign the intent (every credential names an action, a target and a resource)
credential = agent.sign({
    "action": "hasura.request",
    "target": "hasura",
    "resource": "http://localhost:8080/v1/graphql",
})

# Include in headers
response = requests.post(
    "http://localhost:8080/v1/graphql",
    headers={"Vouch-Credential": json.dumps(credential)},
    json={"query": "{ users { id name } }"}
)
```

---

## Learn More

- [Vouch Protocol Documentation](https://github.com/vouch-protocol/vouch)
- [Hasura Auth Webhook Docs](https://hasura.io/docs/latest/auth/authentication/webhook/)

---

*Built with ❤️ for the Agentic Future*
