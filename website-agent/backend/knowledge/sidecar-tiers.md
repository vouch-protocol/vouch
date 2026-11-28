# Sidecar tiers: Go, Python, TypeScript

The Vouch sidecar is the separate process that holds an agent's signing
key. The LLM-running process calls it over HTTP for signatures. Because
the key lives in a different process from the LLM, prompt injection
cannot exfiltrate what is not there.

Three implementations ship today. They are **not interchangeable in
production**. Pick by use case, not language preference.

## Tier table

| Tier | Language | Use case | Key storage | When to pick |
|---|---|---|---|---|
| Production | **Go** | Real deployments | Cloud KMS / file | You will be audited. Small static binary. HSM keys and the FIPS 140-3 path are in the Pro tier. |
| Lightweight | **Python** | Self-hosted, non-regulated | File, env or cloud KMS (`--kms`) | Stack is already Python; ops simplicity matters more than minimal attack surface. |
| Lightweight | **TypeScript** | Self-hosted, non-regulated | File or env | Stack is already Node. |
| Dev | **Python `dev_sidecar`** | Local development only | Ephemeral, in-memory | Local iteration. Never production. |

**Rule of thumb**: if your auditor will ask about the sidecar, run the
Go one.

## Why the tiering

The sidecar is security-critical. The smaller and more auditable its
code surface, the better it does its job. The Go binary is a few
thousand lines of audited code with no runtime dependencies. The
Python and TypeScript sidecars necessarily bring in their language
runtimes and a web framework. That is a real difference.

We ship Python and TypeScript sidecars anyway because:
- Local development should not require installing a Go toolchain.
- Operationally simpler one-language stacks are valuable for teams who
  cannot adopt Go for sidecar deployment.
- Reference implementations in three languages prove the protocol is
  not tied to one runtime.

## What the Go sidecar adds

To keep them minimal, the Python and TypeScript sidecars leave out
sensitive-mode JWE wrapping (ML-KEM 768). If you need it, switch to the Go
sidecar (`--sensitive`). That switch is the design intent, not a workaround.

All three sign the post-quantum proof set with `--hybrid` and serve
`/sign/hybrid`. The Python and Go sidecars take a cloud key with `--kms`, and
the TypeScript sidecar has no `--kms`. Each sidecar process signs as one DID.

Two things live outside the sidecars. HSM keys are in the Pro tier, and
heartbeat session validation runs in its own service, `vouch validator`.

## Cross-language equivalence

All three sidecars expose the same HTTP API:
- `GET  /health` — liveness probe
- `GET  /did` — the sidecar's DID
- `GET  /.well-known/did.json` — DID Document (optional, dev-friendly)
- `POST /sign` — sign an intent, return a Verifiable Credential

A contract test suite verifies that each implementation accepts and
rejects the same inputs and emits semantically equivalent credentials.

## Switching tiers

The HTTP API is identical. An agent that talks to the Python sidecar
can talk to the Go sidecar with one env-var change:

**macOS / Linux**

```bash
export VOUCH_SIDECAR_URL=http://localhost:8877
```

**Windows (PowerShell)**

```powershell
$env:VOUCH_SIDECAR_URL = "http://localhost:8877"
```

The agent code does not change. The DID changes (production agents
use a real did:web rooted on your domain), and the key material
changes (production loads from KMS).
