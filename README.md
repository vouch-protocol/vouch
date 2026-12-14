# Vouch Protocol™

<p align="center">
 <img src="docs/assets/vouch-wordmark.png" alt="Vouch Protocol" width="400">
</p>

<sub><em>Vouch Protocol™ is a common-law trademark.</em></sub>

<p align="center"><strong>The Open Standard for Identity & Provenance of AI Agents</strong>
</p>

<p align="center">
 <a href="https://c2pa.org"><img src="https://img.shields.io/badge/C2PA-Member-0891b2?style=for-the-badge&logo=data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0id2hpdGUiPjxwYXRoIGQ9Ik0xMiAyQzYuNDggMiAyIDYuNDggMiAxMnM0LjQ4IDEwIDEwIDEwIDEwLTQuNDggMTAtMTBTMTcuNTIgMiAxMiAyek0xMCAMTdsLTUtNSAxLjQxLTEuNDFMMTAgMTQuMTdsNy41OS03LjU5TDE5IDhsLTkgOXoiLz48L3N2Zz4=" alt="C2PA Member"></a>
 <a href="https://contentauthenticity.org"><img src="https://img.shields.io/badge/CAI-Member-f97316?style=for-the-badge&logo=data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0id2hpdGUiPjxwYXRoIGQ9Ik0xMiAxTDMgNXY2YzAgNS41NSAzLjg0IDEwLjc0IDkgMTIgNS4xNi0xLjI2IDktNi40NSA5LTEyVjVsLTktNHptMCAyLjE4bDcgMy4xMnY1LjdjMCA0LjgzLTMuMjMgOS4zNi03IDEwLjU4VjMuMTh6Ii8+PC9zdmc+" alt="CAI Member"></a>
 <a href="https://identity.foundation"><img src="https://img.shields.io/badge/DIF-Member-6F2DA8?style=for-the-badge&logo=data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0id2hpdGUiPjxwYXRoIGQ9Ik0xMiAyQzYuNDggMiAyIDYuNDggMiAxMnM0LjQ4IDEwIDEwIDEwIDEwLTQuNDggMTAtMTBTMTcuNTIgMiAxMiAyem0tMiAxNWwtNS01IDEuNDEtMS40MUwxMCAxNC4xN2w3LjU5LTcuNTlMMTkgOGwtOSA5eiIvPjwvc3ZnPg==" alt="DIF Member"></a>
 <a href="https://lfaidata.foundation"><img src="https://img.shields.io/badge/Linux_Foundation-Member-333333?style=for-the-badge&logo=linux-foundation&logoColor=white" alt="Linux Foundation Member"></a>
</p>

<p align="center">
 <a href="https://github.com/vouch-protocol/vouch"><img src="https://img.shields.io/badge/Protected_by-Vouch_Protocol-00C853?style=flat&labelColor=333&logo=data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgd2lkdGg9IjI0IiBoZWlnaHQ9IjI0Ij48cGF0aCBmaWxsPSIjMDBDODUzIiBkPSJNMTIgMjBMMiA0aDRsNiAxMC41TDE4IDRoNEwxMiAyMHoiLz48L3N2Zz4=" alt="Protected by Vouch"></a>
 <a href="https://www.bestpractices.dev/projects/11688"><img src="https://www.bestpractices.dev/projects/11688/badge" alt="OpenSSF Silver"></a>
 <a href="https://codecov.io/gh/vouch-protocol/vouch"><img src="https://codecov.io/gh/vouch-protocol/vouch/branch/main/graph/badge.svg" alt="Code Coverage"></a>
 <a href="https://discord.gg/mMqx5cG9Y"><img src="https://img.shields.io/badge/Discord-Join_Community-7289da?logo=discord&logoColor=white" alt="Discord"></a>
</p>

<p align="center">
 <a href="https://codespaces.new/vouch-protocol/vouch"><img src="https://github.com/codespaces/badge.svg" alt="Open in GitHub Codespaces" height="28"></a>
</p>

<p align="center">
 <a href="https://github.com/vouch-protocol/vouch/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="Apache 2.0 License"></a>
</p>

<p align="center">
 <strong><a href="https://vouch-protocol.org/reference/">Developer reference</a></strong>: every policy key, command-line flag, sidecar route and refusal reason, and the <a href="https://vouch-protocol.org/reference/python/">Python</a>, <a href="https://vouch-protocol.org/reference/typescript/">TypeScript</a> and other APIs, generated from the code.
</p>

---

## Quick Start

```bash
# Install (Linux and macOS). On Windows, use: pip install vouch-protocol
curl -fsSL https://vouch-protocol.org/install.sh | sh

# Run vouch with no arguments and pick what you want to do
vouch
```

Prefer to do it by hand? It is three commands:

```bash
pip install vouch-protocol

# One command to configure SSH signing + Vouch Protocol branding
vouch git init

# All future commits are now signed. GitHub shows ✅ Verified once the signing key
# is uploaded to your account (the command does it with the gh CLI when you have
# it, otherwise it opens the page and shows the key to paste)
git commit -m "Secure commit"
```

Setting up an agent instead of git signing? `vouch onboard --quick` makes a working identity, a `vouch-policy.json`, a verifier and a heartbeat setup in one command.

---
---

## What Vouch Protocol does

An AI agent that acts for a person should not carry that person's login token. Vouch Protocol gives the agent an identity of its own, lets the person hand it a signed grant for exactly what it may do, and lets the service it calls check every call against that grant.

- **An identity for each agent.** A DID with an Ed25519 key, and an optional post-quantum key. A `did:key` needs nothing hosted, and anyone can verify it offline.
- **A signed credential for every call.** The agent signs what it is about to do (the action, the service and the resource) as a W3C Verifiable Credential, and a service accepts each credential once.
- **Delegation that only narrows.** A person grants an agent part of their authority, and the agent can pass part of that on to a sub-agent. Each step can only narrow the action, the resource, the time and the spend, never widen them, and the service checks the whole chain back to the person. See [Delegate to an agent](#5-delegate-to-an-agent).
- **One guard on the receiving side.** An MCP server, a FastAPI route, a Hasura webhook or any function checks each credential against one [policy file](#one-policy-file) before it runs.
- **Keys the model never sees.** The [signing sidecar](#the-signing-sidecar) holds the key and signs only what the policy allows, so a prompt injection has no key to leak.
- **Trust that has to stay live.** Heartbeats, short-lived session vouchers and revocation, so an agent that stops checking in loses trust.

[Read the spec →](docs/vouch_guide.md) | [Try the demos →](https://vouch-protocol.org/demos/) | [Join Discord →](https://discord.gg/mMqx5cG9Y)

### On the command line
- **`vouch init`** makes an agent identity (a DID, an Ed25519 key and a post-quantum key). On its own it makes a did:key, which needs nothing hosted. `--domain` makes a did:web, whose DID document `vouch did-document` prints. `vouch whoami` prints the saved DID.
- **`vouch sign` / `vouch verify`** sign a payload and verify it.
- **`vouch policy init` / `vouch policy check`** write a starter `vouch-policy.json` and tell you every problem in one.
- **`vouch sidecar`** runs the signing sidecar, which holds your agent's key so the model never has it.
- **`vouch validator`** runs a heartbeat validator: agents send a signed heartbeat at every interval and get back a short-lived session voucher.
- **`vouch git`** signs every git commit, set up in one command, with a verified badge for your README.
- **`vouch run`** starts an agent inside a file-access fence on Linux: `vouch run -- python agent.py`. The kernel lets it reach its workspace and the paths you list, and keeps your keys out of its reach. See [Fenced runs](docs/fenced-run.md).
- **`vouch scan`** finds leaked key material in your code before it ships.
- **`vouch attribute`** records an AI assistant's lines under the assistant's key and your lines under yours, so you can prove which of you wrote a line. See [the Claude Code integration](vouch/integrations/claude_code/README.md).
- **`vouch history`** shows everything your machine keeps about one agent in one timeline, with every record checked. See [docs/agent-history.md](docs/agent-history.md).

### More for agents
- **MCP signer (`vouch-mcp-signer`)**: a Model Context Protocol server, so any MCP client (Claude Desktop, Cursor, any agent) can create an identity and sign and verify credentials.
- **Authority freshness**: a signed authority state with a counter that only goes up, so a state change (a fraud signal, a suspended mandate) takes effect at once for a high-consequence action. See [docs/authority-freshness.md](docs/authority-freshness.md).
- **SPIFFE bridge**: ties an agent to the SPIFFE ID of the workload it runs as, so a guard refuses a credential that arrives from any other workload. See [docs/spiffe-bridge.md](docs/spiffe-bridge.md).
- **OpenTelemetry traces**: sign, verify and guard decisions in your own traces, with a fixed reason for each refusal. See [docs/observability/opentelemetry.md](docs/observability/opentelemetry.md).

---

## How it works

```mermaid
flowchart LR
  P["👤 Principal<br/>did:web:user.example.com"]
  A["🤖 AI Agent<br/>did:web:agent.example.com<br/>+ Signing Sidecar"]
  C["📄 Vouch Protocol credential<br/>VC + Data Integrity<br/>(eddsa-jcs-2022)"]
  API["🔐 API Endpoint<br/>Guard + vouch-policy.json"]
  V{"✅ Allowed"}

  P -->|"Delegation VC"| A
  A -->|"sign(intent)"| C
  C -->|"Vouch-Credential<br/>header"| API
  API -->|"guard.check()"| V
```

1. **Generate Identity**: `vouch init` makes an Ed25519 keypair and a DID. A did:key needs nothing hosted. For a did:web, publish a DID Document listing the key (`#key-1` for Ed25519, plus `#key-2` as a Multikey for ML-DSA-44 when you add the post-quantum key).
2. **Sign Action**: The agent (or its sidecar) issues a Verifiable Credential carrying `action`, `target`, and `resource`, secured by an `eddsa-jcs-2022` Data Integrity proof.
3. **Send to API**: Send the credential in the `Vouch-Credential` request header (or in the `_meta` of an MCP call).
4. **Guard**: The API resolves the issuer's DID, validates the proof, checks the time window, that the credential names exactly this call, that the issuer is trusted and that the policy's rules allow it, and marks the credential used so it cannot be replayed.

It is built on open standards: Verifiable Credentials (VC Data Model 2.0), Data Integrity proofs (`eddsa-jcs-2022`), Decentralized Identifiers (`did:key`, `did:web`, `did:webvh`), Multikey and JCS canonicalization (RFC 8785), with an optional post-quantum proof (`mldsa44-jcs-2024`, and `slhdsa128-jcs-2024` on top). A credential signed in Python, TypeScript or Go is byte-identical, checked against shared test vectors.

---

## Install

One package, with an extra for each thing you want on top:

```bash
pip install vouch-protocol                       # the core: identity, signing, verifying, guards, heartbeats
pip install "vouch-protocol[mcp,fastapi]"        # more than one extra at once
pip install "vouch-protocol[all]"                # every extra except openvla and dev
```

The package carries the Rust core as a built-in extension. There is one ready-made wheel per platform, covering Python 3.9 and later, so pip needs no compiler. On a platform without a ready-made wheel, pip builds from source, which needs a Rust toolchain (https://rustup.rs), and so does an editable install from a checkout. On a Raspberry Pi, see [docs/raspberry-pi.md](docs/raspberry-pi.md).

`import vouch` loads in a few milliseconds and pulls in only the names most programs need. Everything else is at its full module path (`vouch.heartbeat.canary`, `vouch.profiles.robotics`), and loads when you import it.

| Extra | Adds |
|---|---|
| `mcp`, `fastapi`, `hasura` | The guard for MCP servers, FastAPI and Starlette routes, and the Hasura auth webhook |
| `mcp-signer` | The MCP signer server (`vouch mcp-signer`, `vouch-mcp-signer`) |
| `validator` | The heartbeat validator service (`vouch validator`) |
| `sidecar` | The Python launcher and client for the Go sidecar (no extra packages) |
| `langchain`, `langgraph`, `crewai`, `openai`, `a2a`, `claude-agent-sdk`, and [the others](#integrations) | The framework signers under `vouch.integrations` |
| `yaml`, `redis`, `metrics`, `tracing`, `spiffe`, `aws`, `gcp` | YAML policy files, a shared replay store, Prometheus and OpenTelemetry, the SPIFFE bridge, and cloud keys |

A guard or server that needs an extra you have not installed stops with the exact `pip install "vouch-protocol[<extra>]"` line.

---

## Sign, verify and guard

### 1. Make an identity

```bash
vouch init -y          # makes a did:key: nothing to host, anyone can verify it offline
vouch whoami           # prints its DID
```

The identity is saved in `~/.vouch/keys`, and the commands below find it there. For an identity on your own domain, run `vouch init --domain agent.example.org`, then host the file that `vouch did-document --out did.json` writes at `https://agent.example.org/.well-known/did.json`.

`vouch init` also writes the identity as a key file in `~/.vouch/keyfiles` and prints its path, so `VOUCH_KEY=<that file>` signs as the same identity on another machine or in a container (an identity locked with a passphrase gets no key file). Older key files convert once with `vouch keys convert <file> --out <new file>`.

On a server, name the key with `VOUCH_KEY` instead: a key file, `keyring:<did>`, `kms:aws:<key>` or `kms:gcp:<key version>`, the key itself, or `ephemeral` for a throwaway key while you try things out. `VOUCH_DID` picks the identity when more than one is saved, and `VOUCH_KEY_PASSPHRASE` unlocks an encrypted key file.

### 2. Sign an action (agent side)

From the command line:
```bash
vouch sign '{"action":"read_database","target":"users_table","resource":"https://api.example.org/v1/users"}' --json > credential.json
```

Or from Python, with the identity you just saved:
```python
import json
from vouch.autosign import resolve_signer

signer = resolve_signer()   # the identity `vouch init` saved, or the one VOUCH_KEY names

credential = signer.sign(
  action='read_database',
  target='users_table',
  resource='https://api.example.org/v1/users',
)
print(json.dumps(credential)[:80])
```

To sign every tool call an agent makes, with no wiring and nothing for the model to remember:
```python
from vouch import sign_tools, current_credential

def search(query: str) -> str:
  return "results for " + query

tools = sign_tools([search])     # each call is signed before the tool runs
tools[0]("vouch protocol")
print(current_credential()["issuer"])
```

### 3. Check it (service side)

From the command line:
```bash
vouch verify credential.json
```

From Python:
```python
import vouch

agent_did = "did:key:z6Mk..."   # the DID you trust (`vouch whoami` prints yours)
is_valid, passport = vouch.verify(credential, trusted_roots=[agent_did])
# A did:key is accepted once you list it here, or pass its key with
# public_key=.... A did:web issuer's key is read from its DID document.
print(is_valid, passport.intent)
```

A verifier accepts each credential once, so that a copied credential cannot be replayed. Verifying the same credential a second time in a demo returns `(False, None)`. To check it again while you experiment, pass `replay_store=False`: `vouch.verify(credential, replay_store=False)`. The `vouch verify` command checks one credential and does not remember it from one run to the next, so it accepts the same credential again. `vouch.verify` remembers each credential it accepted for as long as the process runs, and a guard can share its memory across processes and replicas (`VOUCH_REPLAY_STORE`).

### 4. Guard a service with a policy

A service that acts on credentials reads one file, `vouch-policy.json`: who may call, how long a credential may live, and what each caller may do.

```bash
vouch policy init       # writes a starter vouch-policy.json
vouch policy check      # prints every problem in it, one per line, each with its place in the file
```

A small one, with the DID from `vouch whoami` in place of the placeholder:

```json
{
  "version": 1,
  "target": "payments",
  "trust": { "issuers": ["did:key:z6Mk..."] },
  "rules": [
    {
      "did": "did:key:z6Mk...",
      "allow": [{ "action": "pay", "resource": "invoice/*" }]
    }
  ]
}
```

Then one guard decides every call, and a thin adapter puts it in front of your framework. Each credential must name exactly this call (its action, this service as the target, and the call's resource), come from a trusted issuer, live no longer than the policy allows, and be unused. It is marked used only after every other check passes.

```python
import vouch
from vouch.guard import Guard, Refused, require

guard = Guard(vouch.load_policy())      # ./vouch-policy.json, or the file VOUCH_POLICY names

@require(guard, resource=lambda args: args["invoice"])
def pay(invoice: str) -> str:
  return "paid " + invoice

pay("invoice/42", credential=credential_for_this_call)   # runs
```

A refusal raises `Refused`, whose `.decision` says why (`credential already used`, `no matching rule`, `untrusted issuer`, and so on), and the function body never runs.

Every receiving side has the same shape:

```python
# MCP servers (pip install "vouch-protocol[mcp]"): every tool is guarded by default
from vouch.guard.mcp import FastMCP

mcp = FastMCP("payments")            # reads vouch-policy.json, or takes policy= or guard=

@mcp.tool(resource=lambda args: args["invoice"])
def pay_invoice(invoice: str) -> str:
  return "paid " + invoice
# The credential travels in the call's _meta. A client that cannot set _meta passes it in
# the tool's `credential` argument instead, as the credential's JSON in a string.
# Already have a server? vouch.guard.mcp.guard_server(server, guard=guard) guards its tool calls.
```

```python
# FastAPI and Starlette routes (pip install "vouch-protocol[fastapi]")
from typing import Annotated, Any
from fastapi import Depends, FastAPI
from vouch.guard.fastapi import RouteGuard

app = FastAPI()
route_guard = RouteGuard(guard)

@app.get("/reports")
async def reports(passport: Annotated[Any, Depends(route_guard(action="read"))]):
  return {"agent": passport.sub}
# The credential comes in the Vouch-Credential header. Its resource is the request:
# what vouch.guard.http_resource returns for it (the method and the URL, and for a
# method with a body, a hash of the body), so the agent signs that same string.
```

The Hasura auth webhook (`vouch.guard.hasura`), OpenAI tool calls (`vouch.guard.openai`) and A2A Agent Cards (`vouch.guard.a2a`) use the same guard. For TypeScript, the same engine ships in the SDK (`Guard`, `checkRequest`, `requireGuard`), and `@vouch-protocol-official/mcp-guard` is the thin adapter for MCP servers.

### 5. Delegate to an agent

The person, or the platform acting for them, grants the agent part of their authority. The agent signs each call under that grant with its own key, so it never holds the person's key or token, and anything outside the grant is refused before it is signed:

```python
import vouch
from vouch import Agent, delegate

person = Agent(persist=False)   # the person the agent works for
agent = Agent(persist=False)    # the agent, with an identity of its own

# One action on one service, under one path, for an hour.
grant = delegate(
  action="read", target="reports-api", resource="https://reports.example.com/q4/",
  to=agent.did, signer=person.signer, valid_seconds=3600,
)

credential = agent.sign(
  action="read", target="reports-api",
  resource="https://reports.example.com/q4/summary", parent_credential=grant,
)
print(vouch.verify(credential, trusted_roots=[person.did], replay_store=False)[0])   # True

# Outside the grant: refused with a ValueError that names the rule it breaks.
# agent.sign(action="read", target="reports-api",
#            resource="https://reports.example.com/payroll", parent_credential=grant)
```

On the service side, name the person as a starting point the guard trusts, and accept agents that carry a grant from them:

```json
{
  "version": 1,
  "target": "reports-api",
  "trust": { "roots": ["did:key:z6Mk...the person..."], "acceptDelegates": true },
  "rules": [{ "did": "*", "allow": [{ "action": "read", "resource": "https://reports.example.com/q4/*" }] }]
}
```

The guard then accepts the agent's credential only when its chain leads back to the person and stays inside every grant on the way. An agent with no grant is refused as an `untrusted issuer`. To pass on part of a grant, the agent calls `delegate(..., parent=grant)` and hands the sub-agent `vouch.grant_chain(grant, sub_grant)`. `delegate(..., max_spend=100)` caps what each action under the grant may spend. `sign_tools(tools, parent=grant)` signs every tool call under the grant.

### 6. Keep trust live with a heartbeat validator

A validator takes a signed heartbeat from an agent at every interval and answers with a short-lived session voucher. It reads the `heartbeat.validator` section of its policy: `agents` lists the agents it accepts, and `requireAudience` (on by default) means a heartbeat must name this validator. Put your agent's DID from `vouch whoami` in `validator-policy.json`:

```json
{
  "version": 1,
  "heartbeat": {
    "validator": {
      "agents": ["did:key:z6Mk..."],
      "requireAudience": true
    }
  }
}
```

```bash
pip install "vouch-protocol[validator]"
vouch validator --dev --did did:web:localhost --policy validator-policy.json   # a local trial on 127.0.0.1:8088
```

The agent sends its heartbeat over HTTP:

```python
import httpx
from vouch.autosign import resolve_signer
from vouch.heartbeat.session import HeartbeatSession

agent = resolve_signer()                      # the identity `vouch init` saved
session = HeartbeatSession(
  subject_did=agent.did,
  signer=agent,
  audience="did:web:localhost",               # the validator's DID: GET /healthz names it
)
beat = session.build_request()
answer = httpx.post("http://127.0.0.1:8088/heartbeat", json=beat.to_dict())
print(answer.status_code, answer.json()["ok"])  # 200 True, with a signed session voucher
```

`vouch.heartbeat.scheduler.HeartbeatScheduler` sends one at every interval and resends when a send fails. How trust decays, how session chains catch a copied key, and how a guard asks for a live session are in [docs/heartbeats.md](docs/heartbeats.md).

---

## One policy file

`vouch-policy.json` is the one place a guard, the MCP signer, the validator and the sidecar read their settings. Each section is optional, and each component checks that the sections it needs are there.

| Section | What it holds |
|---|---|
| `target` | The service name a credential must carry |
| `trust` | Who may call: `issuers`, pinned `keys`, delegation `roots`, `acceptDelegates` |
| `credential` | How long a credential may live (`maxLifetime`, 1 hour by default), its size, clock skew, post-quantum requirement, the suites a credential must carry (`requireSuites`) |
| `checks` | Revocation, delegation chains, and whether a resource is required |
| `rules` | What each caller (a DID, or `"*"`) may do: action, target and resource patterns, with an optional consequence tier |
| `freshness` | How live trust must be per tier: a session voucher, a trust threshold, authority freshness |
| `network` | The replay store, the hosts and origins a server answers, and DID resolution |
| `heartbeat` | The validators a guard trusts, and the validator's own settings |
| `signing` | What the signers will sign: default and maximum validity, the post-quantum proof, consent |
| `robotics` | How large a robot log one check reads (`maxInputBytes`, `maxItems`); longer logs are checked in segments |

A policy that does not load stops the component, and it prints every problem, one per line, with the file and the place in it. A JSON Schema ships in the package and at `schemas/vouch-policy-1.json`. JSON is read everywhere. YAML is read too in Python and TypeScript (`pip install "vouch-protocol[yaml]"`).

The environment names only the things a file should not hold:

| Setting | Meaning |
|---|---|
| `VOUCH_POLICY` | The policy file |
| `VOUCH_KEY`, `VOUCH_KEY_PASSPHRASE`, `VOUCH_DID` | The signing key, its passphrase and which identity to use |
| `VOUCH_DIR` | Vouch Protocol's own folder (default `~/.vouch`) |
| `VOUCH_REPLAY_STORE` | A shared store for used credentials, such as `redis://...` |
| `VOUCH_SIDECAR_HOST`, `VOUCH_SIDECAR_PORT`, `VOUCH_SIDECAR_TOKEN` | The sidecar's address and the token its callers send |
| `VOUCH_MCP_TRANSPORT`, `VOUCH_MCP_HOST`, `VOUCH_MCP_PORT` | The MCP signer server's transport and address |
| `VOUCH_VALIDATOR_HOST`, `VOUCH_VALIDATOR_PORT`, `VOUCH_VALIDATOR_REVOKE_TOKEN`, `VOUCH_VALIDATOR_DATA_DIR` | The validator's address, its `/revoke` credential and its data folder |

The command-line tools also keep a personal policy in `$VOUCH_DIR/policy.json`. `vouch trust <did or domain>` adds a delegation starting point to it, and only the command-line tools read it. A guard or library verifier never reads anything it was not handed.

---

## The signing sidecar

The sidecar is one Go program. It holds the agent's key and signs what the agent is about to do, so a prompt-injected model has no key to leak. The agent asks it over HTTP on localhost, and the sidecar signs only what the policy's `rules` allow for its own DID.

```bash
vouch policy init                             # then add rules for the DID from `vouch whoami`
vouch sidecar --policy vouch-policy.json      # listens on 127.0.0.1:8877
```

`vouch sidecar` finds the Go binary and starts it with the flags you gave. When there is none, it downloads the ready-made binary for your platform from the sidecar's GitHub release, checks it against the SHA-256 this package pins for that release and the release's `SHA256SUMS`, keeps it in `~/.vouch/bin` and runs it (`VOUCH_SIDECAR_NO_DOWNLOAD=1` turns the download off). The TypeScript SDK ships a launcher that does the same (`vouch-sidecar-ts`). Other ways to get the binary:

```bash
# a sidecar-v* release: vouch-sidecar-<os>-<arch> and SHA256SUMS, from
#   https://github.com/vouch-protocol/vouch/releases
docker run ghcr.io/vouch-protocol/sidecar:latest        # the container image
cd go-sidecar && bash build-native.sh && go build ./cmd/vouch-sidecar   # from source: Rust, Go and a C compiler
```

The sidecar will not start without a policy file. The policy's `signing` section sets the validity window, the post-quantum proof and consent, and its `network` section sets the browser origins and host names it answers. `--key` (or `VOUCH_KEY`) picks the key (a key file, `keyring:<did>`, `kms:aws:<key>`, `kms:gcp:<key version>`, or `ephemeral`), and `VOUCH_SIDECAR_TOKEN` is the bearer token callers send.

From Python:

```python
import vouch
from vouch.servers.sidecar import SidecarClient

sidecar = SidecarClient()      # http://127.0.0.1:8877
credential = sidecar.sign({"action": "transfer", "target": "payments", "resource": "invoice/42"})
print(vouch.verify(credential, replay_store=False)[0])
```

An agent that holds a grant from a person or another agent passes it as `parent_credential`. The sidecar builds the delegation links itself and refuses anything outside the grant.

---

## Integrations

Each framework has an extra of the same name on the one package. Each one signs every tool call, with optional delegation back to a human principal, and never runs a tool unsigned: a call that cannot be signed answers the model with the reason.

| Framework | Install |
|---|---|
| Model Context Protocol | `vouch-protocol[mcp]` (guard), `vouch-protocol[mcp-signer]` (signer for Claude Desktop, Cursor and any MCP client) |
| LangChain, LangGraph | `vouch-protocol[langchain]`, `vouch-protocol[langgraph]` |
| CrewAI | `vouch-protocol[crewai]`, with supervisor-to-worker delegation that can only narrow authority |
| A2A (Agent2Agent) | `vouch-protocol[a2a]`: binds an Agent Card to an identity, so two agents can verify each other |
| OpenAI function calls | `vouch-protocol[openai]` |
| Microsoft Agent Framework, Pydantic AI, AWS Strands, LlamaIndex, Claude Agent SDK | `[agent-framework]`, `[pydantic-ai]`, `[strands]`, `[llama-index]`, `[claude-agent-sdk]`. See [docs/integrations/agent-frameworks.md](docs/integrations/agent-frameworks.md) |
| AutoGen, Google ADK, Vertex AI, n8n, Goose | `[autogen]`, `[adk]`, `[vertex]`, `[n8n]`, `[goose]` |
| Vercel AI SDK, Mastra (TypeScript) | `signAiSdkTools` and `signMastraTools` in `@vouch-protocol-official/sdk` |
| Attenuating Authorization Tokens (AAT) | [`integrations/aat`](integrations/aat/README.md): checks an AAT chain before an MCP tool call runs and links the Vouch credential to the token that authorised it |
| MLflow, safetensors | `[mlflow]`, `[safetensors]`: a credential on a model artifact, bound to its digest |

Every wrapper takes `amount=` (TypeScript `amount`), so a grant can cap what an agent spends. [See all integrations →](vouch/integrations)

---

## SDKs

| Language | Where | What it is |
|---|---|---|
| Python | `pip install vouch-protocol` | The reference implementation, the command line, the guards, the servers |
| TypeScript | `@vouch-protocol-official/sdk` | The SDK, the guard engine and the sidecar launcher, on the core through WebAssembly |
| Go | `go-sidecar/` | The signing sidecar and the signer, on the core through cgo |
| Rust | `core/vouch-core` | The canonical crypto and decision code the others share |

Python, TypeScript and Go run the protocol's rules on the same Rust core, so they produce byte-identical output, checked against the shared vectors in `test-vectors/`. Wrappers for Swift, the JVM (Java and Kotlin), .NET and C++ are in `sdks/`; they are experimental.

---

## In production

- **Cloud keys**: Ed25519 keys in AWS KMS and Google Cloud KMS sign credentials, and the private key never leaves the service (`VOUCH_KEY=kms:aws:<key>` or `kms:gcp:<key version>`, for the sidecar and the Python signer). Azure Key Vault does not offer Ed25519 keys.
- **One replay store for every replica**: `VOUCH_REPLAY_STORE=redis://...`.
- **Revocation**: revoke a single credential with a status list, or a whole DID with the registry.
- **Heartbeat validator service**: `vouch validator`, with a container image and a Kubernetes manifest.
- **Post-quantum proofs**: a credential can carry an `mldsa44-jcs-2024` proof beside its `eddsa-jcs-2022` proof (and an SLH-DSA proof on top), and a verifier can require them with `credential.requireSuites`. See the [post-quantum guide](docs/hybrid-pq-implementation-guide.md).
- **Threat model**: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

---

## Experimental

These work and have tests, but they are not where the project is focused, and their APIs may change.

- **Robotics profile**: identity, physical capability scopes, a black box and a ROS 2 action gate for robots. See [docs/robotics.md](docs/robotics.md).
- **C2PA Content Credentials**: `vouch media sign --c2pa` signs an image with a C2PA manifest that carries the signer's identity. See [examples/c2pa](examples/c2pa/README.md).
- **Vouch Sonic and the mobile app**: an audio watermark that carries provenance through sound, in [`mobile/`](mobile/).
- **Browser extension** (`browser-extension/`) for Chrome and Edge, and the **VS Code extension** (`vscode-vouch/`).
- **Assistant packages**: a Claude Skill (`claude-skill/`), an OpenAI Custom GPT (`openai-gpt/`), a Gemini Gem (`gemini-gem/`) and a Gemini CLI extension (`gemini-extension/`).
- **Gatekeeper GitHub App** (`github-app/`): verifies commit signatures on every pull request.
- **Agent Trust Index** (`agent-trust-index/`): scans agents in the wild for whether they can prove who they are.
- **Language wrappers** for Swift, the JVM, .NET and C++ (`sdks/`).

---

## Documentation

- [Quick Start](#quick-start)
- [Developer reference](https://vouch-protocol.org/reference/): every policy key, command-line flag, sidecar route and refusal reason
- [Demos](https://vouch-protocol.org/demos/)
- [Vouch Specification (v1.7 normative)](https://vouch-protocol.com/specs/)
- [Protocol Specification (developer guide)](docs/vouch_guide.md)
- [MCP quick start](docs/mcp-quickstart.md)
- [Threat Model and Security Considerations](docs/THREAT_MODEL.md)
- [CHANGELOG](CHANGELOG.md), with an "Upgrading to 4.0" guide that maps every removed name to its replacement
- [FAQ and Discussions](https://github.com/vouch-protocol/vouch/discussions)
- Other languages: Python quickstart in [Hindi](docs/translations/hi/quickstart.md)

---

## Community

- **Discord** - Ask questions, share use cases → [Join now](https://discord.gg/mMqx5cG9Y)
- **GitHub Discussions** - Technical discussions → [Start a discussion](https://github.com/vouch-protocol/vouch/discussions)
- **Twitter/X** - Updates and announcements → [@Vouch_Protocol](https://x.com/Vouch_Protocol)

---

## Contributing

Contributions welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Looking for a place to start? Browse our [good first issues](https://github.com/vouch-protocol/vouch/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22), and open a ready-made dev environment with one click using the [Open in GitHub Codespaces](https://codespaces.new/vouch-protocol/vouch) badge above.

**Where help is most useful:**
- [ ] Put Vouch Protocol in front of your own MCP server or API, and open an issue about whatever got in the way
- [ ] Cross-implementation interop test vectors (more edge cases for JCS, VC, post-quantum proof sets)
- [ ] Tutorials and worked examples for regulated-sector deployments
- [ ] Independent security review and audit

## Contributors

Everyone whose contribution is merged gets a signed Verified Contributor certificate and a place on [vouch-protocol.org/contributors](https://vouch-protocol.org/contributors/). GitHub lists them on this page too, under Contributors.

---

## License

**Apache License 2.0**: See [LICENSE](LICENSE)

You can use this freely in commercial and open-source projects.

*The Vouch Protocol specification is being developed as a open standard submission via the open standards group. The implementation is also being proposed to the Linux Foundation's AI & Data Foundation.*

## Prior Art Disclosures

We publish more than 130 defensive prior-art disclosures, covering methods across agent identity, delegation, media provenance, post-quantum cryptography and AI safety, to keep them free from patent capture. They are dedicated to the public domain under **CC0 1.0 Universal**, so anyone may copy, quote and build on them without asking. [See the full list →](docs/disclosures/README.md)

## Acknowledgments

Inspired by SSL/TLS, OAuth 2.0 and Verifiable Credentials. Built by [Ramprasad Gaddam](https://www.linkedin.com/in/rampy) ([Twitter/X](https://x.com/rampyg)).

---

**Star this repo if you find it useful.**

[Star on GitHub](https://github.com/vouch-protocol/vouch) | [Join Discord](https://discord.gg/mMqx5cG9Y) | [Follow on X](https://x.com/Vouch_Protocol)
