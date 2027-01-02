---
name: vouch-protocol
description: Add identity, signed actions and permission checks to AI agents and robots with Vouch Protocol, in Python, TypeScript, Go, Rust, Swift, JVM, .NET, C or the browser. Use it when someone names Vouch Protocol, the vouch command, vouch-policy.json, VOUCH_GRANT or a Vouch Credential, wants an agent's tool calls signed (MCP, LangChain, LangGraph, CrewAI, AutoGen, OpenAI, Claude, Pydantic AI, Strands, LlamaIndex, Mastra), wants an MCP server or a web API to check which agent may do what and how much it may spend, gives an agent part of someone's permission, or asks about agent DIDs, delegation chains, Data Integrity proofs, post-quantum signatures, revocation, heartbeats, a root of trust, SPIFFE workloads, ROS 2 or Gemini Robotics robots, or proof of what an agent did. Skip it for logins, OAuth or TLS where no agent acts.
---

# Vouch Protocol

This skill describes Vouch Protocol 5.0.

Vouch Protocol is an open standard that gives autonomous AI agents
cryptographic identity, intent attestation, and continuous trust
verification. It's the "SSL certificate for AI agents."

This skill helps developers integrate Vouch into their codebase across
many languages over one shared Rust core (Python, TypeScript, Go, Swift, JVM, .NET, C, and WebAssembly) and explain protocol behaviour
without forcing the user to read the full specification.

## When to use this skill

Invoke when the user:

- Asks how to sign or verify agent actions cryptographically
- Mentions Vouch by name or package (`vouch-protocol`, `@vouch-protocol-official/core-wasm`, `vouch-sidecar`)
- Wants to add agent identity to their LangChain / LangGraph / CrewAI / MCP / AutoGen / AutoGPT / Goose / Vertex AI / Google ADK / n8n / MLflow / safetensors / Streamlit flow
- Asks about Verifiable Credentials, Data Integrity proofs, or DIDs in the context of AI agents
- Asks about post-quantum signatures (from 5.0.0 tool calls, grants, job cards and robot credentials carry an `eddsa-jcs-2022` proof plus an `mldsa44-jcs-2024` proof by default)
- Is building a multi-agent system and needs delegation chains
- Asks how to revoke compromised agent credentials
- Is debugging cross-language credential verification
- Wants to prove an agent's track record, commit a verdict before its outcome, or settle a prediction against what actually happened
- Wants one identity across several devices without copying a private key, or needs to recover a root identity from Shamir shares
- Needs several custodians to jointly sign one action, or asks about threshold signatures, M-of-N signing keys, or FROST
- Wants to anchor agent identity to an authority, mentions a Root of Trust, a recognized issuer, an authority-issued identity, `verify_identity_chain`, or the `vouch root` CLI
- Asks how to prove a party held to an agreed pace of autonomous development, or mentions the Pacing Profile or `vouch.profiles.pacing`
- Needs a suspended mandate to stop a high-consequence action immediately rather than when trust decays, or mentions Authority Freshness, `authorityEpoch`, or an `AuthorityState` credential
- Builds agents with Microsoft Agent Framework, Pydantic AI, AWS Strands, LlamaIndex, the Claude Agent SDK or Mastra and wants every tool call signed
- Runs a robot on ROS 2 and wants only signed, in-scope actions to reach the actuators, or asks about installing on a Raspberry Pi
- Already uses SPIFFE or SPIRE and wants to tie an agent to the workload it runs as
- Wants Vouch Protocol decisions in OpenTelemetry traces, or needs to see everything one agent did (`vouch history`)

## What it covers, and the words that point to it

- Agent identity and signed actions; triggers include `pip install vouch-protocol`, `npm install @vouch-protocol-official/core-wasm`, the `vouch-sidecar` binary (download it from a `sidecar-v*` release), and references to agent identity, signed tool calls, or non-repudiation for AI actions.
- Outcome evidence: commit-before-outcome verdicts (OutcomeCommitmentCredential) and settlement attestations (OutcomeAttestationCredential) that prove an agent's track record cannot be backdated or cherry-picked.
- Cross-device identity (one identity across many devices via per-device keys and delegation, with Shamir recovery shares for the root) and FROST(Ed25519) threshold signing (splitting a key among several custodians so a threshold of them sign together, with the full key never existing whole).
- The Root of Trust for Machine Identity: an optional authority layer where a verifier pins one Vouch Protocol root, the root issues a RecognizedIssuerCredential naming an issuer and its recognizedActions, and a recognized issuer issues an AgentIdentityCredential binding an agent DID to attributes; triggers include Root of Trust, recognized issuer, authority-issued identity, VouchRootOfTrust, verify_identity_chain, and the `vouch root init` / `recognize` / `issue-identity` / `verify-chain` CLI.
- The enroll-then-verify flow, where `build_identity_bundle` and `verify_bundle` package an action, an identity, and its recognition into one portable bundle verified against a single pinned root, so verifying an action also verifies the agent identity; triggers include identity bundle, root-anchored verify, trust.roots, and the `vouch agent enroll` / `vouch agent verify --bundle FILE --root DID` CLI.
- Signed media, sealed envelopes and tool checks in every SDK (Python, TypeScript, Go, Rust, C++, .NET, Java, Swift): signing a picture or sound and checking who made it (`signImageNative`, C2PA manifests, attribution, `embedWatermark`), envelopes and signed routes (`buildEnvelope`, `buildRouteRecord`, `TransportManager`), and signed tools (`signTool`, `checkTool`, `scanText`). See `reference/media.md`.
- The OpenAI integration (`pip install "vouch-protocol[openai]"`, `vouch/integrations/openai.py`): signing the tool (function) calls an OpenAI agent makes, with `sign_tool_call`, `signed_tool`, and `sign_tools`, and checking them with `vouch.guard.openai.check_tool_call`, across the OpenAI SDK function calling (Chat Completions and the Responses API) and the OpenAI Agents SDK; triggers include the openai extra, OpenAI tool-call signing, signed OpenAI function calls, and OpenAI Agents SDK identity.
- Authority Freshness, which makes a change in authority state an input to trust freshness alongside elapsed time: an authority publishes a signed AuthorityState credential carrying a monotonic authorityEpoch and a status, and a verifier refuses a LivePass minted under an older epoch for a high-consequence action even when its time-decay trust still passes; triggers include Authority Freshness, authorityEpoch, AuthorityState, evaluate_authority_freshness, the freshness tiers of vouch-policy.json, AuthorityFacts, live authority co-sign, and the reason codes authority_epoch_stale and authority_epoch_unknown.
- Guards, records and tool calls in every language (Python, TypeScript, Go, Rust, C++, .NET, Java, Swift): a guard in front of your own code, A2A card, OpenAI tool call and Hasura checks, one-line guarded MCP calls (`agent.call`), rules in code (`Rules`), the audit trail, outcome commits and waited actions, opening the saved identity (`AgentIdentity.load()`), keys held elsewhere (`from_backend`), checking a grant before using it (`check_parent_grants`), and what a refusal says (which check failed, the signed time, a tool that exists but is not allowed). See `reference/integrations.md`, `reference/delegation.md` and `reference/troubleshooting.md`.
- The robotics regulatory evidence pack (a robot's credentials checked against all five built-in conformance profiles, EU AI Act high-risk, ISO 10218, ISO/TS 15066, EU Machinery Regulation 2023/1230, and UL 3300, with one signed conformance attestation per profile) and the VLA accountability loop (verified model provenance on load, a pre-actuation physical scope gate, and a tamper-evident black box around a vision-language-action planner such as Gemini Robotics ER 2); triggers include EU AI Act robot evidence, robot conformance profiles, evidence pack, VLA accountability, robot black box, and pre-actuation gate.
- The policy file (`vouch-policy.json`, one file read by every guard, the MCP signer, the vitals service, the sidecar and the media server), its `rules` (a rule matches an action, a target, and a resource with glob patterns on the resource: '*' is one path segment, '**' is any depth, and an optional `except` list that keeps part of what an entry allows closed, for that entry's action, to the callers of its block and everyone under their grants; calls it covers must name a plain resource of their own), and the one guard engine (`vouch.guard.Guard`) behind `vouch.guard.mcp.FastMCP` (a drop-in replacement for the MCP SDK's FastMCP in which every registered tool is protected by default and refuses to run without a Vouch Credential that verifies and passes the policy), `vouch.guard.fastapi.RouteGuard`, and the OpenAI, A2A and Hasura guards; triggers include vouch.guard, vouch-policy.json, `vouch policy init`, protected MCP server, policy rules, policy except, `--except`, action target resource, VOUCH_POLICY, VOUCH_KEY, unprotected tool, and MCP tool call authorization; the TypeScript equivalents are `Guard` and `requireGuard` in @vouch-protocol-official/sdk and `McpServer` and `guardServer` from @vouch-protocol-official/mcp-guard.
- Swarms of agents and job cards (new in 5.0.0): the owner signs one job card, written by hand or drafted from the prompt, with what the agent is free to do, what it may do only so many times, and what it must ask about first; the agent and every helper it makes share one set of limits, and it works in all eight languages; triggers include job card, `vouch job`, `vouch job approve`, swarm, helpers, sub-agents sharing a limit, `AgentIdentity.job_card`, `jobCard`, `JobCard`, `MemoryJobStore`, `job_full`, `job_ask` and `job_outside`. See `reference/swarms.md`.
- The Pacing Profile (`vouch.profiles.pacing` in Python, and in every language since 5.0.0), verification primitives for proving a party held to an agreed pace of autonomous system development: compute census and restraint, autonomy depth (recursion), pre-registered steps, compute custody, pace epochs, sequential fuse, committed red lines, oversight ratio, weight-bound load authorization, sealed dissent, and simultaneous-reveal disclosure; triggers include Pacing Profile, vouch.profiles.pacing, red line commitment, pace epoch, compute census, and sealed dissent.
- Signed tool calls in Microsoft Agent Framework, Pydantic AI, AWS Strands Agents, LlamaIndex and the Claude Agent SDK (`vouch.integrations.agent_framework`, `pydantic_ai`, `strands`, `llama_index`, `claude_agent_sdk`, each with `sign_tools`, plus `signing_middleware`, `sign_toolset` or `signing_hook`) and in Mastra (`signMastraTools`); the ROS 2 action gate (`vouch_ros2`: signed action requests, operator grants, `sign_action_request`, `sign_operator_grant`, `verify_blackbox_file`) and Raspberry Pi wheels; the SPIFFE bridge (`vouch.identity.spiffe`, `VouchSpiffeBinding`, SPIRE, SVID, mTLS peer SPIFFE ID, `Guard(spiffe=...)`, the Go `spiffe` package); OpenTelemetry traces (`vouch.telemetry.enable`, `enableTelemetry`, `record_refused_issuers`, the `tracing` extra); and `vouch history` (one agent's timeline from local records, each one checked).

- Payments: a signed budget checked before an AI agent pays, including an AP2 payment mandate or an x402 payment request (`BudgetVerifier`, `verify_mandate_within_budget`). See `reference/budgets-limits-audit.md`.
- The dangerous-mix check, `vouch trifecta`: it warns when one agent can read private data, read text from strangers, and send data out. See `reference/integrations.md`.
- Reasoned actions (the agent signs why it acted, and the reason can stay sealed) and canary chains (a running check that a heartbeat comes from the same running agent). See `reference/accountable-autonomy.md` and `reference/state-verifiability.md`.
- Framework add-ons also cover Google ADK (`vouch.integrations.adk`, `protect_tools`), AutoGPT, n8n (`N8NHelper`), MLflow and safetensors model files, and Streamlit. See `reference/integrations.md`.
- Editor, repository and CI tools: the VS Code extension, the browser extension, the `vouch-scan` GitHub Action, the Gatekeeper GitHub App, signed git commits (`vouch git init`, `vouch git verify`), line-by-line AI authorship (`vouch attribute`), `vouch grade`, `vouch audit export`, HTTP API clients, and the Amnesia bridge. See `reference/integrations.md`.

## Integration: lead with one line

When a developer asks how to add Vouch to an agent, lead with the one-line,
deterministic path, then show lower-level APIs only if they ask:

- `vouch init --yes` once to provision an identity (resolved automatically
  afterward, no env plumbing in agent code). It is a did:key, which needs
  nothing hosted; `vouch whoami` prints its DID. `--domain` makes a did:web,
  whose DID document `vouch did-document` prints for hosting. A service that
  keeps its key elsewhere sets `VOUCH_KEY` (a key file,
  `kms:aws:<key>` or `kms:gcp:<key version>`, the key itself, or `ephemeral`
  for a throwaway key) and `VOUCH_DID`. `vouch init --env` prints both.
- `import vouch` then `agent.tools = vouch.sign_tools([tool_a, tool_b])` so
  every tool call is signed in Python before it runs. No prompt, no reliance on
  the model calling a signing tool. The framework adapters (LangChain,
  LangGraph, CrewAI, AutoGen, OpenAI, Microsoft Agent Framework, Pydantic AI,
  AWS Strands, LlamaIndex, the Claude Agent SDK) have the same `sign_tools`.
- For decorator frameworks (CrewAI, LangChain, AutoGPT, AutoGen),
  `<framework>.autosign()` signs every tool framework-wide.
- Verify: check your own credential with
  `AgentIdentity.load().verify(credential)`. To check another agent's, pass both
  of its public keys: `public_key=` and `mldsa_public_key=`. A did:web agent
  needs neither.
- To protect a service, write its policy once:
  `vouch policy init --root yourcompany.com` writes a `vouch-policy.json` for
  grants from your company (an agent holding one may call, within its grant), and
  `vouch policy check` validates it. A did:web agent needs nothing more. A did:key
  agent signs with two keys, and its name holds only one, so also add both under
  `trust.keys` (`vouch whoami --mldsa-key` prints the second). From 5.1.0 on, pin the
  owner alone when its grants name the agents' keys: the agent sends the owner
  the output of `vouch whoami --keys`, and the owner runs
  `vouch delegate --to agent.txt ...`. Every guard reads that file: `Guard()`
  and `guard.check(credential, Call(action=..., resource=...))` in plain code,
  `vouch.guard.require(guard, action=..., resource=..., amount=...)` as a decorator,
  `RouteGuard` for FastAPI (`Depends(route_guard(action="charge"))`, needs the
  `fastapi` extra), `vouch.guard.mcp.FastMCP` for an MCP server (needs the `mcp`
  extra; works on mcp 1.x and on mcp 2.x, which speaks the 2026-07-28 revision
  of MCP), and `HasuraWebhook`, `check_tool_call` (OpenAI) and `check_agent_card`
  (A2A) for those. A card that lists the Vouch Protocol A2A extension holds its
  credential there (5.1.0; see `reference/integrations.md`). The policy says who may call (`trust.issuers`, `trust.keys`,
  `trust.roots`), what each DID may do (`rules`), and how fresh the caller must
  be (`freshness`). A credential that carries a delegation chain also needs its
  trusted starting point: list it under `trust.roots`, pass
  `vouch.verify(credential, trusted_root=["yourcompany.com"])`, or run
  `vouch trust yourcompany.com` once, which adds it to the policy in use.
- Every guard behaves the same way. A credential may live at most one hour by
  default (`credential.maxLifetime`, never more than 12 hours). It is bound to
  the exact call: action, target and resource are compared exactly. Each
  accepted credential works once. Rules are always applied. The HTTP resource is
  `METHOD <url>`; POST, PUT and PATCH (and a DELETE with a body) also bind the
  body (`POST <url>#sha256:<hex>`). A refusal maps to HTTP 401 (caller not
  established), 403 (not allowed), 503 (the guard could not answer) or 413
  (too large). Over HTTP the credential travels in the `Vouch-Credential`
  header, or in a JSON body as `vouchProtocol.credential` (new in 5.1.0), which
  no header limit stops.
- A refusal has a fixed `reason`, and often a `help` sentence that says what to
  do next. When a chain of grants is the problem, a credential was already
  used, or a job card refuses it, it also has a fixed `code`, such as
  `scope_exceeds_parent`, `nonce_replay` or `job_full`. The code is spelled the same in every language. In a program,
  match on the `code` when there is one, else on the `reason` (`code` and `help` are new in 5.0.0; not in 4.4.1), and show the
  `help` to the user. The 29 codes are in `reference/troubleshooting.md`.
- A server can cap how long a grant may last with `credential.maxGrantLifetime`
  (such as `30d`), and keep part of a rule closed with `except` (both are new in 5.0.0; not in 4.4.1). A credential that
  ends while it is being checked is refused. `vouch scan` never prints a key.
- Delegate with `vouch.delegate(..., to=agent_did)` plus `vouch.sign_tools([...], parent_credential=grant)`. To pass a grant on, give it as `parent_credential=`; the new grant names its parent by a digest, and the delegatee is handed the grant chain from `vouch.grant_chain(parent, sub_grant)`, a list of grants with the root first. A sub-grant handed on alone is refused. `vouch.verify` checks every grant in the chain: signature, delegatee, currency, that the chain starts at a trusted root, and that no step is broader than the one before it.
- `import vouch` gives a small set of names (`AgentIdentity`, `Signer`, `Verifier`, `Guard`, `sign_tools`, `delegate`, `grant_chain`, `verify`, `resolve_did`, and a few more). Everything else is imported from its module, for example `from vouch.crypto import jcs`, `from vouch.did import webvh`, `from vouch.identity import threshold` or `from vouch.profiles.robotics import ...`.
- Job cards (`vouch job`, `owner.job_card(...)`): one owner-signed grant for a whole job. Vouch Protocol checks actions, not thoughts: each guarded action is checked against the card, and a mistake the card allows still gets through. Lead with limits the owner writes (`vouch job --limits card.yaml`, `limits=`). A card suggested from a prompt is an optional draft for the owner to check: word rules, no model, it does not understand the prompt, and it only narrows the owner's rules (a tool the prompt does not clearly name asks first, private and secret data is never free, broad tools such as `run_sql` ask first, a vague prompt gets one question). With `heartbeat.vitals` set, every tier requires a live pass unless it says `"requireSession": false`. See `reference/python-sdk.md` and `reference/cli-flags.md`.
- Install only what you use: `pip install vouch-protocol` for the core, and an extra per integration, for example `pip install "vouch-protocol[langchain]"`, `[mcp]`, `[fastapi]`, `[vitals]`, `[media-server]`, `[transport]`, `[robotics]` or `[all]`.

If an agent used an older name, the one-line fixes are: `protect` is now `vouch.sign_tools`, `AsyncVerifier` is `Verifier.averify`, and the old guard entry points are `vouch.guard.Guard`, `vouch.guard.require` and `vouch.guard.mcp`. Details are in `reference/integrations.md` and `reference/python-sdk.md`.

## Quick orientation

A Vouch credential is a JSON object that:

1. Names an agent (`did:web:agent.example.com` or `did:key:z6Mk...`)
2. Names the action (`intent.action`, `intent.target`, `intent.resource`)
3. Carries two Data Integrity proofs by default, Ed25519 and ML-DSA-44 (post-quantum)
4. Optionally lists a delegation chain back to the human principal
5. Optionally references a `credentialStatus` for per-credential revocation

Three SDKs, all producing byte-identical credentials:

- **Python**: `vouch/` (most complete reference SDK; runs its rules on the Rust
  core through an extension built into the package, with one ready-made wheel per
  platform. A source build or an editable install needs a Rust toolchain)
- **TypeScript**: `packages/sdk-ts/` (browser and Node; runs its rules on the
  Rust core through `@vouch-protocol-official/core-wasm`, which installs with it.
  In a browser, call `initCore(bytes)` once with the core's `.wasm` bytes)
- **Go**: `go-sidecar/` (long-running daemon for the Identity Sidecar pattern;
  runs its rules on the Rust core through cgo)

Cross-language interop is guaranteed by JCS canonicalization (RFC 8785) and by
the Python, TypeScript and Go SDKs calling the same Rust core for verifying,
signing and delegation. A credential signed in Python verifies in TypeScript or Go and vice
versa.

## Tasks and quickstarts

### "Can I see it all work in 5 minutes?"

Yes: the "5-minute quickstart" section of `reference/quickstart.md`. It goes from
`pip install vouch-protocol` (or `npm i @vouch-protocol-official/sdk`) and
`vouch init` to a credential with two signatures, a check, a job card from one
prompt, and a guard refusing a call outside the card. Each step shows its exact
output. The Python steps are one file: `examples/quickstart_5min.py`. It needs
Vouch Protocol 5.0.0 or newer.

### "What is the fastest way to get started, with no code?"

Install the CLI in one line on Linux or macOS (on Windows, `pip install vouch-protocol`):

```bash
curl -fsSL https://vouch-protocol.org/install.sh | sh
```

Then run `vouch` with no arguments for a short menu (sign git commits, or create an agent identity). For a full agent setup with recommended defaults and no prompts, `vouch onboard --quick` writes a working identity, a `vouch-policy.json`, a verifier, and heartbeat config in one command. Point non-programmers here first, then move to the SDK snippets below when they want to write code.

For someone new who wants to learn by doing, and has Vouch Protocol 5.0.0 or newer, point them to the notebook lesson: `examples/notebooks/01-first-guarded-server.ipynb` (https://github.com/vouch-protocol/vouch/blob/main/examples/notebooks/01-first-guarded-server.ipynb). It starts a guarded server, signs a call and shares a smaller permission with a second agent.

### "How do I sign my agent's action?"

An `AgentIdentity` holds an identity and signs with it, so one object does both:

```python
from vouch import AgentIdentity

agent = AgentIdentity(persist=False)  # a new did:key identity, kept in memory only
signed = agent.sign(
    action="submit_claim",
    target="claim:HC-001",
    resource="https://insurance.example.com/claims/HC-001",
    valid_seconds=300,
)
```

The `signed` dict is a full Verifiable Credential with a Data Integrity
proof attached as a sibling object. It is human-readable JSON.

TypeScript and Go equivalents in `reference/typescript-sdk.md` and
`reference/go-sidecar.md`. The lower-level way, with `generate_identity` and
`Signer`, is in `reference/python-sdk.md`. New in 5.0.0, in Python:
`Signer(private_key=Path("agent.key.json"))` loads a key file, and `did` comes
from the file.

For someone new who wants a protected MCP server, point them to the lesson in
the repository, `docs/lessons/first-protected-mcp-server.md` (it also runs as a
Colab notebook), and see `reference/quickstart.md`. Install with
`pip install "vouch-protocol[mcp]"`: the `[mcp]` extra brings the MCP SDK.

### "How do I verify a credential someone else signed?"

```python
import vouch

# A signed call carries two signatures, Ed25519 and ML-DSA. A did:key name
# holds only the Ed25519 key, so hand over both of the signer's public keys.
# `agent` is the signer from the example above.
outcome = vouch.verify(
    signed,
    public_key=agent.public_key_jwk,
    mldsa_public_key=agent.signer.public_key_mldsa(),
)
is_valid, passport = outcome
if is_valid:
    print(f"Verified: {passport.sub} did {passport.intent}")
else:
    print("Rejected:", outcome.reason)  # outcome.code is the fixed code, when there is one
```

Check your own credential with `AgentIdentity.load().verify(credential)`. To
check another agent's, pass both of its public keys: `public_key=` and
`mldsa_public_key=`. A did:web agent needs neither: its web document lists both.

Verification checks the credential's shape (`vouchVersion`, a non-empty
`intent.resource`), the signature (a key is always needed: pass it, or let the
verifier find it from a did:web or did:webvh issuer; a did:key issuer is
accepted only once you name it, with its keys), that every proof belongs
to the issuer and is made for `assertionMethod`, the validity window,
`credentialStatus` (on by default, `check_status=False` turns it off), and any
delegation chain, which needs trusted roots. Vouch Protocol remembers every short-lived credential it accepts until it expires, so it can never be used twice. If you run more than one server, give them one shared store. DID-level
revocation is its own check: give a guard a `RevocationRegistry`
(`Guard(policy, revocation_registry=registry)`).

### "How do I add post-quantum signatures?"

They are already on (from 5.0.0). `sign` and `delegate` add an `eddsa-jcs-2022`
proof (Ed25519, 64 bytes) and an `mldsa44-jcs-2024` proof (ML-DSA-44, 2,420
bytes) over the same document, and an SLH-DSA proof too when the signer holds
that key. Verifiers expect both.

```python
from vouch import Verifier

signed = agent.signer.sign(
    action="submit_claim",
    target="claim:HC-001",
    resource="https://insurance.example.com/claims/HC-001",
)
# The verifier needs the ML-DSA-44 key too. A did:web DID lists it in its DID
# document; for a did:key or a local check, pass it.
ok, passport = Verifier.verify(
    signed,
    public_key=agent.public_key_jwk,
    mldsa_public_key=agent.signer.public_key_mldsa(),
)
```

- Ed25519 only: `post_quantum=False` when signing, and
  `require_post_quantum=False` (policy `"credential": {"requirePostQuantum": false}`)
  when verifying.
- A did:key signer: pin both keys (`trust.keys`: `{"ed25519": ..., "mldsa": ...}`).
- ML-DSA-65 is an option (`vouch init --post-quantum-suite mldsa65-jcs-2024`).
  ML-DSA-87 is refused until the W3C draft defines it.
- ML-DSA keys are written in base64url (`u`). `z` ones are refused.

See `reference/post-quantum.md` for the migration narrative.

### "How do I keep the agent's private key out of the LLM?"

Use the Identity Sidecar pattern: a separate process holds the key, the
LLM never sees it.

**macOS / Linux**

```bash
# vouch-sidecar from a sidecar-v* release on GitHub, checked against SHA256SUMS
VOUCH_KEY=ephemeral vouch-sidecar --did did:web:agent.example.com --policy vouch-policy.json --port 8877
```

**Windows (PowerShell)**

```powershell
# vouch-sidecar-windows-amd64.exe from a sidecar-v* release on GitHub, checked against SHA256SUMS
vouch-sidecar.exe --did did:web:agent.example.com --policy vouch-policy.json --port 8877 --key ephemeral
```

Get the binary from a `sidecar-v*` release at
https://github.com/vouch-protocol/vouch/releases, the container image
`ghcr.io/vouch-protocol/sidecar`, or build it from source with
`go-sidecar/build-native.sh`. From Python, `vouch sidecar` downloads and checks
it for you.

The sidecar reads a policy file (`--policy`, `VOUCH_POLICY`, or
`./vouch-policy.json`). Its rules must allow the sidecar's own DID the actions it
signs, and `vouch onboard` writes a starter. There is one sidecar, the Go binary,
also published as the container image `ghcr.io/vouch-protocol/sidecar`. After
`pip install vouch-protocol`, `vouch sidecar` finds that binary (or the one named
by `VOUCH_SIDECAR_BIN`) and starts it as the identity `vouch init` saved.

The agent's code calls `POST http://localhost:8877/sign` with the
credential body and receives a signed credential back. Prompt injection
cannot exfiltrate keys that are never in the LLM's context.

On Linux, `vouch run -- python agent.py` starts the agent inside a fence
the kernel enforces. It can reach its workspace and the paths you add,
and never the key store, so the key is out of the agent's reach on disk
too. `vouch run --plan -- python agent.py` shows the fence first.
With `vouch run --grant FILE --grant-issuer DID`, the kernel also holds the
agent to the files, connections and pings a signed grant lists, through the
`vouch-ebpf` helper. Grant entries can carry the labels `private_data`,
`untrusted_input` and `exfiltration`: the kernel then lets the agent's tree
hold any two in one run and refuses the step that would add the third.

See `reference/sidecar.md`.

### "How do I build a delegation chain?"

A human principal signs a delegation to an agent, the agent signs a
sub-delegation to a sub-agent, and the sub-agent signs the actual
action. Each link narrows the resource scope. The verifier walks the
chain backward.

When an agent passes a grant on, the new grant names its parent by a
digest, and the sub-agent is handed the grant chain: a list of grants,
root first. Pass that list as `parent_credential=` when signing.

See `reference/delegation.md` for the construction and verification flow.

### "How do I use one identity across many devices?"

Each device mints its own key locally, and a root identity delegates
scoped, time-bound authority to that device's DID. A device signs its
actions with its own key, chained under the root grant, so the private
key never travels between devices. `verify_delegated_chain` ties a
device's action back to the trusted root. Lose a device and you revoke
it; lose the root and you rebuild it from Shamir recovery shares.

```python
from vouch import AgentIdentity
from vouch.identity.fleet import enroll_device, verify_delegated_chain

root = AgentIdentity("alice.example", persist=False)
phone = AgentIdentity(persist=False)  # a did:key minted on the phone
grant = enroll_device(root, device_did=phone.did, action="charge",
                      target="api.bank", resource="https://api.bank/invoices")
action = phone.sign(action="charge", target="api.bank",
                    resource="https://api.bank/invoices/42", parent_credential=grant)
result = verify_delegated_chain([grant, action],
                                trusted_root={root.did: root.public_key_jwk})
```

`AgentIdentity` holds an identity and signs with it.

See `reference/cross-device-identity.md` for enrollment, revocation, and
recovery.

### "How do I require several custodians to jointly sign one action?"

FROST(Ed25519) threshold signing: split a key among several custodians so
that any threshold of them can sign together, without the full private key
ever existing whole, not even during signing. The result is a standard
Ed25519 signature, so it verifies exactly like any other credential.

```python
from vouch import Signer
from vouch.identity import threshold
from vouch.identity.threshold import ThresholdSigner

generated = threshold.generate_key(min_signers=2, max_signers=3)
threshold_signer = ThresholdSigner(generated.shares[:2], generated.group_public_key)

signer = Signer.from_backend(
    did="did:web:agent.example",
    public_key=generated.group_public_key.public_key_jwk,
    sign=threshold_signer.sign,
)
# A shared key is an Ed25519 key, so this credential carries that one signature.
credential = signer.sign(action="read", target="t", resource="https://x/y", post_quantum=False)
```

A verifier takes it with `require_post_quantum=False` (in a policy,
`"credential": {"requirePostQuantum": false}`).

This is distinct from the recovery shares above: recovery reconstructs a
key once, for a deliberate restore; threshold signing never reconstructs
the key at all, and is meant for live, repeated signing. Available in every
SDK (Python, TypeScript, Go, JVM, .NET, C, Swift), all binding the same
audited `frost-ed25519` core. See `reference/threshold-signing.md`.

### "My agent makes helpers. How do I keep them all inside one job?"

Approve the job once. Every helper stays inside it. Give the prompt and the agent's tools to `vouch job`:

```bash
vouch job "Look up 20 customers and email Asha when done" --tools tools.json --contacts contacts.json --target acme-dev -- python agent.py
```

It shows a job card (free to do, limited, ask me first), and only your yes signs it, with your key. The agent gets a fresh key of its own and the card, and `sign_tools` signs each call under it. Each helper gets its own identity and a grant under the card, so the whole family shares one set of limits: "Stopped: 20 of 20 customers used. Ask the owner for more." `vouch job` shows the counts and waiting requests, `vouch job approve 3` says yes to one call, and `vouch revoke` with the card's file, or `vouch revoke st_...` with the id `vouch job` printed, stops the job. On the tool side, every guard in all eight languages checks and counts job calls (`rules.allow("crm_lookup", resource="job:*/*")` in Python). A call that leaves out an argument a line rules on is refused. Owners who run a service sign cards with `job_card` (Python and C++), `jobCard` (TypeScript, Java and Swift), `JobCard` (Go and .NET) or `job::issue` (Rust). Where the agent cannot be fenced (anything but Linux with Landlock), the owner key needs a passphrase; a key locked by the OS vault, the `vouch init` default, is refused, so make one with `VOUCH_VAULT=none VOUCH_DIR=<a new folder> vouch init`. See `reference/swarms.md`.

### "How do I stop an agent, or take back a grant?"

At a server, in the folder that holds its `vouch-policy.json`:

```bash
vouch revoke did:key:z6Mk...   # or: vouch revoke grant.json
```

It counts from the next call on, with no restart. `vouch revoke` alone lists
what is stopped, and `--undo` lets it in again. To take a grant back on every
server at once, give it with `vouch delegate --status-list URL`: then
`vouch revoke grant.json`, and put the file it names on your web server. See
`reference/revocation.md`.

From code (new in 5.0.0): `guard.revoke(did_or_grant)`, `guard.unrevoke(...)`, `guard.revoked()` (same names in every SDK).

### "Where is the audit trail? Is it automatic?"

Yes (new in 5.0.0). Each guard writes `vouch-audit.jsonl` next to the policy
file, one line for each decision. Read it with `vouch history <DID>`. In the
policy, `"audit": false` turns it off, and `{"file": ..., "required": true}`
picks the file and refuses a call that cannot be recorded. See
`reference/budgets-limits-audit.md`.

### "My agent pays for things. How do I cap what it can spend?"

Sign a budget for the agent, then check each payment before you make it. An AP2
mandate or an x402 request becomes a small dict with `amount`, `currency` and
`payee`, checked with `verify_mandate_within_budget(...)`. To hold a daily total,
spend through `BudgetVerifier.check_and_record(...)`. Vouch Protocol checks the
payment; it does not move money. See `reference/budgets-limits-audit.md`.

### "How do I sign a photo or a sound and check who made it?"

Sign the file and keep the record with it. If anyone changes the file, the check
fails. It needs the media extra, `pip install "vouch-protocol[media]"`:

```python
from vouch.profiles.media.native import sign_image_native, verify_image_native

signed = sign_image_native("photo.jpg", signer, signer.get_did(), "Ana")   # signer: a vouch.Signer
print(verify_image_native(signed.output_path, public_key=signer).is_valid)

# Someone else has your DID and your ML-DSA key ("vouch whoami --mldsa-key" prints it).
ml_key = signer.public_key_mldsa_multikey()
print(verify_image_native(signed.output_path, mldsa_public_key=ml_key).is_valid)
```

This record carries two signatures (Ed25519 and ML-DSA). Read one made with an
older version with `require_post_quantum=False`. Every SDK signs pictures, and C2PA
Content Credentials and audio watermarks too. See `reference/media.md`.

### "How do I revoke a specific credential?"

BitstringStatusList: flip the bit at the credential's index, re-sign
the BitstringStatusListCredential, and republish. Verifiers fetch the
list and check the bit.

```python
from vouch import StatusList
from vouch.status.list import build_status_list_entry

status_list = StatusList(status_list_id="https://issuer.example/status/1")
index = status_list.allocate_index()

# Attach to credential at issuance
signed = signer.sign(
    intent={...},
    credential_status=build_status_list_entry(
        status_list_credential="https://issuer.example/status/1",
        status_list_index=index,
    ),
)
```

To revoke later: `status_list.revoke(index)` and republish. See
`reference/revocation.md`.

### "How do I stop an agent the moment its mandate is suspended?"

Time-decay alone will not do it. A treasury or trading agent can hold a
LivePass whose decayed trust is still above threshold at the instant its
mandate is suspended, and a revocation cache may not refresh for minutes.
Authority Freshness adds authority state as a second input:

```
freshness(action) = f(elapsed_time, authority_state_version, consequence)
```

The authority publishes a signed `AuthorityState` credential carrying
`authorityEpoch`, a counter that only goes up, and a `status` (`active`,
`suspended`, `incident`, `exposure_breached`, `revoked`, of which only `active`
lets a state-freshness action proceed). Every authority-relevant transition
bumps the epoch. The live pass records the epoch the agent reported in its
heartbeat. The guard reads its tiers from the policy file (`freshness.tiers`),
the vitals services it trusts from `heartbeat.vitals`, and what it knows
about the authority from an `authority_source` function that returns
`AuthorityFacts`. A live pass minted under an older epoch is refused:

```python
from vouch import AgentIdentity, Signer, Guard, Call, HeartbeatSession, HeartbeatVitals, generate_identity
from vouch.guard import AuthorityFacts
from vouch.credential import sign_live_pass
from vouch.status.authority import sign_authority_state, verify_authority_state

agent = AgentIdentity(persist=False)
vitals_key = Signer.from_keypair(generate_identity())
authority = Signer.from_keypair(generate_identity())

# The agent's heartbeat carries the authority's state at epoch 5; the live pass records it.
state5 = sign_authority_state(authority, authority_epoch=5, subject_did=agent.did)
# Pin both keys of the authority you trust.
authorities = {authority.did: {
    "ed25519": authority.get_public_key_multikey(),
    "mldsa": authority.public_key_mldsa_multikey(),
}}
vitals = HeartbeatVitals(
    vitals_did=vitals_key.did, agent_keys=[agent], trusted_authorities=authorities
)
session = HeartbeatSession(
    subject_did=agent.did, signer=agent.signer, audience=vitals_key.did, authority_state=state5
)
result = vitals.validate(session.build_request().to_dict())
live_pass = sign_live_pass(result.live_pass, vitals_key)

# The authority has since moved to epoch 6, and the verifier has checked that state.
state6 = sign_authority_state(authority, authority_epoch=6, subject_did=agent.did)
ok, passport = verify_authority_state(state6, trusted_authorities=authorities)

RESOURCE = "https://pay.example.com/transfer"
policy = {
    "version": 1,
    "target": "invoice:42",
    "trust": {
        "issuers": [agent.did],
        # A did:key name holds one key of the two, so pin both, for the vitals service too.
        "keys": {agent.did: {"ed25519": agent.signer.get_public_key_multikey(),
                             "mldsa": agent.signer.public_key_mldsa_multikey()},
                 vitals_key.did: {"ed25519": vitals_key.get_public_key_multikey(),
                                  "mldsa": vitals_key.public_key_mldsa_multikey()}},
    },
    "rules": [{"did": agent.did, "allow": [{"action": "transfer", "resource": RESOURCE}]}],
    "heartbeat": {"vitals": [vitals_key.did]},
}
guard = Guard(policy, authority_source=lambda issuer, live_pass: AuthorityFacts(
    last_seen_epoch=passport.authority_epoch, current_status=passport.status))

credential = agent.sign(action="transfer", target="invoice:42", resource=RESOURCE)
decision = guard.check(
    credential,
    Call(action="transfer", resource=RESOURCE, tier="sensitive", live_pass=live_pass),
)
print(decision.allowed, decision.reason, decision.note)
# False authority not fresh authority_epoch_stale:seen=6,live_pass=5
```

The consequence tiers are the same `routine` / `sensitive` / `critical`
vocabulary used for bounded-staleness revocation. `routine` is time-decay only.
`sensitive` applies the epoch-collapse rule and is enforced locally, with no
network call at action time. `critical` applies the epoch rule and also
requires a live M-of-N co-sign (`vouch.identity.threshold`, FROST over Ed25519)
read at action time, because a cached epoch is not good enough when the acceptable
window is near zero; the aggregate is a standard Ed25519 signature, so a
verifier needs no threshold-signing code of its own.

The default tier is `routine`. Reason codes are identical in every language, and
the credential is signed with `eddsa-jcs-2022` and pinned by a shared interop
vector at `test-vectors/authority-state/`. Ships in the Rust core and in Python,
TypeScript, and Go. See `reference/state-verifiability.md`.

### "How do I prove an agent's track record?"

Commit a verdict before its outcome is known, then settle it later. The
commitment carries a salted digest of the claim, so the verdict can stay private
yet is provably fixed; the settlement reveals the claim and binds the observed
outcome back to it. Verification rejects a settlement timestamped before its
commitment, so a winning verdict cannot be minted with hindsight.

```python
from vouch import commit_outcome, attest_outcome, verify_attestation

commitment, secret = commit_outcome(
    agent_signer,
    claim={"asset": "XYZ", "direction": "up", "horizon": "2026-07-01"},
    settlement={"method": "market-settlement", "resolutionCriteria": "price at expiry"},
    private=True,
)
# ...after the outcome is observable, a settler (who may be a third party):
attestation = attest_outcome(
    settler_signer, commitment=commitment,
    outcome={"result": "up"}, secret=secret, matches=True,
)
```

See `reference/outcome-evidence.md`. This is the per-verdict evidence layer
underneath the reputation engine.

### "How do I bound or record what an already-authorized agent does?"

The accountable-autonomy runtime is five Python SDK modules: `vouch.profiles.reasoning`
(the agent states why before acting, for that very action, and cannot fabricate or
rewrite it), `vouch.profiles.reasoning.deliberation` (irreversible actions commit an
intent, wait out a challenge window that the verifier counts from a witness it
trusts and checks on its own clock, and can be vetoed before a verifier accepts them), `vouch.profiles.reasoning.caveats` (live
conditions on a delegation link that accumulate down the chain and cannot be
dropped by a descendant), `vouch.profiles.media.provenance` (bind an output to a fingerprint of
the model weights and a Merkle root over the context, reproducible by replay), and
`vouch.accountability.transparency` (an append-only RFC 6962 log with inclusion and consistency
proofs so an action cannot be omitted or rewritten). See
`reference/accountable-autonomy.md`; each has a runnable `examples/*_demo.py` and a
live section on the interactive demos page.

### "How do I stop an agent acting in the gap between two heartbeats?"

A heartbeat proves an agent is still running, not that it still means to do what
it is about to do. Because a session renews on a fixed interval, there is a window
between two heartbeats where nothing is re-checked, and someone who knows the
interval could time a sensitive action to land in that gap on an intent locked in
earlier. Event-triggered intent recheck (the secondary seal) closes it: when a
sensitive action is about to run, the agent locks its current intent again at that
moment and signs it (`vouch.profiles.reasoning` / `vouch.heartbeat.intent`, and the Rust core
`reasoning.rs`). At the high and critical tiers the seal must be witnessed by an
escrow receipt the verifier checks with the escrow's key, and the seal time is the
receipt's `depositedAt`. That time must come after the most recent heartbeat and
recently enough for the tier, and the action's time must be the verifier's own
time, give or take the skew. A too-early seal is refused with `intent_seal_stale`,
a missing receipt with `intent_seal_missing:tier=<n>`; routine actions are
unaffected. It reuses `eddsa-jcs-2022` signing and composes with the Reasoned
Action Proofs and the Heartbeat Protocol. Available in the Python SDK, the Go
sidecar, and the core (Rust and WASM) with shared interop vectors. See
`reference/accountable-autonomy.md`.

### "How do I integrate Vouch with LangChain / CrewAI / MCP?"

Reference implementations under `vouch/integrations/`. See
`reference/integrations.md` for the common pattern.

- LangGraph: `from vouch.integrations.langgraph import sign_tools, sign_node`, wrap
  the tools with `sign_tools([...])` for a `ToolNode` or `create_agent` (from
  `langchain.agents`, which replaces `create_react_agent`), and `@sign_node`
  signs each graph node so the whole graph carries a signed trail. Sync and async
  tools and nodes are both signed. Pass `on_signed=` to collect credentials.
  For tools loaded from an MCP server with `langchain-mcp-adapters`, use
  `SignEachCall(session, target=...)` (or `SignEachCall(connections=...)` with
  `MultiServerMCPClient`): it signs each call and sends the credential in the MCP
  request's `_meta` under `com.vouch-protocol/credential`. It needs
  `langchain-mcp-adapters>=0.3,<0.4`.
- Goose: `pip install "vouch-protocol[goose]"`, then
  `from vouch.integrations.goose import install; install()` registers the Vouch
  MCP signer (`vouch-mcp-signer`) as a Goose extension.
- MCP signer: `pip install "vouch-protocol[mcp-signer]"` (also published as
  `pip install vouch-mcp-signer`) gives the `vouch-mcp-signer` command, or
  `vouch mcp-signer`. To guard an MCP server instead, use
  `vouch.guard.mcp.FastMCP` (the `mcp` extra) or, in TypeScript,
  `McpServer` and `guardServer` from `@vouch-protocol-official/mcp-guard`. A
  client that cannot set `_meta` passes the credential as the `credential`
  argument.

### "How do I anchor an agent's identity to an authority instead of a bare DID?"

Use the Root of Trust for Machine Identity, an optional authority layer. A
verifier pins one Vouch Protocol root, the root recognizes issuers, and a
recognized issuer binds an agent's DID to attributes. The verifier confirms any
agent by walking a short chain back to the single root it trusts, with no
external certificate authority and no central per-agent lookup.


```python
from vouch.identity.root_of_trust import (
    generate_did_key_identity, build_root_of_trust,
    build_recognized_issuer, build_agent_identity_credential, verify_identity_chain,
)
from vouch import Signer

root = Signer.from_keypair(generate_did_key_identity())
root_cred = build_root_of_trust(root, name="Example Machine Identity Root")

issuer = Signer.from_keypair(generate_did_key_identity())
recognized = build_recognized_issuer(root, issuer_did=issuer.did,
                                     recognized_actions=["issueAgentIdentity"])

agent = generate_did_key_identity()
identity = build_agent_identity_credential(issuer, subject_did=agent.did,
    attributes={"owner": "Example Inc.", "model": "claims-assistant-2",
                "capabilityClass": "financial-read"})

# Each did:key name holds only the Ed25519 key, so give the ML-DSA keys too.
mldsa_keys = {s.did: s.public_key_mldsa_multikey() for s in (root, issuer)}
result = verify_identity_chain(identity, recognized, trusted_root=root.did,
                               root_credential=root_cred, mldsa_keys=mldsa_keys)
assert result.ok  # result.agent_did, result.issuer_did, result.root_did, result.attributes
```

An `AgentIdentityCredential` is different: it is a credential an authority signs about an agent identity. `build_agent_identity_credential` makes one; it does not make an `AgentIdentity` object.

With `did:key` identities the whole chain verifies offline. Both the
recognition and the identity accept a `credentialStatus` for revocation. The
CLI mirrors this: `vouch root init`, `vouch root recognize`, `vouch root
issue-identity`, `vouch root verify-chain`. The agent's own `vouch init` is
unchanged; this is additive. It ships in Python, TypeScript, Rust, and Go with
a byte-identical wire format. See `reference/root-of-trust.md`.

### "How do I give a robot a verifiable identity, or enforce physical limits?"

Vouch Protocol has robotics capabilities in every SDK: `vouch.profiles.robotics` in Python, TypeScript, Go,
and the Rust core that flows to Swift, Kotlin/JVM, .NET, C/C++, and WASM.
A robot credential carries two signatures, so a verifier also takes `mldsa_keys={did: ...}`.
They include
hardware-rooted identity (`mint_robot_identity` / `verify_robot_identity`, bound
to a TPM or secure element), model and config provenance
(`build_provenance_attestation`, re-signable on OTA updates), physical capability
scope (`build_physical_scope_credential`, `check_physical_action`, `attenuates`
for narrow-only delegation of force/speed/zone/shift limits), a robot-to-robot
trust handshake (`build_hello` / `build_accept` / `build_confirm` with a
`TrustPolicy`), an encrypted tamper-evident black box (`BlackBoxLog`,
`verify_blackbox_chain`) plus a verifiable kill switch
(`build_killswitch_credential`), a scannable offline passport
(`build_passport` / `encode_passport` into a `vouch-passport:` URI), a liveness
heartbeat (`MotionCollector` / `build_robot_heartbeat` / `is_live`, fresh plus
checked against the robot's scope and in-envelope, so trust is renewed not assumed), robot credential revocation
(`attach_credential_status` / `check_credential_status` per credential, plus the
whole-DID `RevocationRegistry`), and an accountable safety record (`SafetyEventLog`,
`build_safety_record` / `verify_safety_record`, a portable tamper-evident incident
ledger), and perception provenance (`hash_frame`, `PerceptionLog`,
`verify_perception_log`, `build_perception_attestation` /
`verify_perception_attestation`, a hash-linked log of signed sensor-frame records
so a verifier holding a frame can confirm what the robot perceived), a delegation
lease (`build_delegation_lease` / `verify_delegation_lease` / `lease_permits`, a
short-lived scope-bounded grant a robot verifies and acts on entirely offline,
attenuating down a cross-vendor chain), and a physical quorum
(`build_action_approval` / `verify_action_authorization`, a cryptographic
two-person rule that authorizes a high-consequence action only when M of N
attested approvers have each signed it), and robot lifecycle
(`build_ownership_transfer` / `verify_ownership_transfer` / `verify_ownership_chain`,
`build_key_rotation` / `verify_key_rotation` / `verify_key_history`,
`build_decommission` / `verify_decommission`, signed ownership transfers forming a
chain of custody, a key rotation history, and a decommission a verifier honors by
refusing to trust the robot), regulatory conformance
(`check_conformance` / `build_conformance_attestation` /
`verify_conformance_attestation`, machine-checkable reference profiles for ISO
10218, ISO/TS 15066, the EU Machinery Regulation, the EU AI Act, and UL 3300 that
map a robot's credentials to the clauses of a regulation and produce a
deterministic, signable conformance report), and robotics post-quantum signing
(`sign_robot_post_quantum` / `verify_robot_post_quantum` / `verify_robot_credential` / `is_post_quantum` / `migrate_to_post_quantum`
with `HYBRID_CRYPTOSUITE`, an Ed25519 proof and an ML-DSA-44 proof on the same
credential so a robot identity signed today stays safe over a ten to twenty year
service life, with verification that auto-detects a classical credential or a
proof set so a fleet migrates gradually without breaking credentials already in
the field), and cross-embodiment identity
continuity (`build_embodiment` / `verify_embodiment` / `verify_continuity_chain` /
`check_no_fork`, so one agent identity, a mind, runs on one robot body today and a
different body tomorrow: an `AgentEmbodimentCredential` binds the agent to a
body's hardware root for a window, the continuity chain proves the same
accountable agent persisted across bodies, and `check_no_fork` confirms it was
never embodied in two bodies at once), and physical custody handoff
(`build_handoff` / `verify_handoff` / `verify_handoff_chain` / `holder_at` /
`locate_condition_change`, a receiver-signed `CustodyHandoffCredential` recording
that an actor accepted custody of a task or object from another, so a chain of
handoffs from a person to a robot to another robot establishes who held it at each
hop and pins damage or loss to the responsible hop), and robot-to-infrastructure
bounded access (`build_access_grant` / `verify_access_grant` /
`build_access_request` / `authorize_access` / `attenuates_grant`, an
operator-signed `InfrastructureAccessGrant` naming a resource, operations, an
optional zone, and a window, against which a robot's signed
`InfrastructureAccessRequest` is authorized offline at the resource so a robot
opens a door or docks at a charger it does not own with no network call, and every
sub-grant only narrows), and fused-sensor provenance (`hash_fused_output` /
`fusion_inputs_digest` / `build_fused_attestation` / `verify_fused_attestation` /
`verify_fusion_inputs`, a robot-signed `FusedPerceptionAttestation` binding a fused
world model's hash to the ordered input frame hashes, a digest over those inputs,
and a fusion method, so a verifier reproduces the input digest and output hash to
confirm the attestation commits to exactly those inputs and that output, and traces
every fused input back to a frame in the robot's signed perception log), and wear
and degradation attestation (`build_wear_attestation` / `verify_wear_attestation` /
`verify_wear_chain` / `attenuate_for_wear`, a robot signs its own degradation as a
normalized wear level (0 as-new to 1 fully worn) with optional metrics, hash-linked
to the previous attestation so the wear history is tamper-evident, and
`attenuate_for_wear` derives a physical capability scope whose numeric caps are
scaled down by the wear level, a valid attenuation of the original so a worn robot
operates inside a tighter verifiable envelope), and bystander-consent evidence
(`hash_capture` / `build_consent_token` / `verify_consent_token` /
`build_consent_evidence` / `verify_consent_evidence`, a robot in a shared space
records the basis on which it captured the people around it, a bystander signs a
`BystanderConsentToken` bound to one capture hash and the robot so it cannot be
replayed, and the robot signs a `BystanderConsentEvidence` credential binding the
capture to a basis from `CONSENT_BASES` (explicit consent, posted notice,
legitimate interest, redacted) and, for explicit consent, to the covering tokens by
their proof value, holding only hashes and never an image or a bystander's
identifying data; on-device biometric detection and redaction, and managed
consent-registry orchestration, are commercial). Same
Verifiable Credentials as the rest of Vouch, so they verify in every language. A
curated robotics surface (verify a robot credential, mint and verify identity,
conformance, passport, action check, and PQ sign) is also callable from the C,
C++, .NET, JVM, and Swift wrappers through a `VouchRobotics` class (a
`vouch::robotics` namespace in C++), for verifying and integrating from those
languages. Two runnable worked flows compose these capabilities end to end: the
regulatory evidence pack (`examples/robotics_ai_act_evidence_pack.py`, with
TypeScript, Go, and Rust ports) checks a robot's credential set against all five
built-in profiles (EU AI Act high-risk, ISO 10218, ISO/TS 15066, EU Machinery
Regulation 2023/1230, UL 3300) and signs one verifiable conformance attestation
per profile, and the VLA accountability loop
(`examples/robotics_vla_accountability_loop.py`) wraps a vision-language-action
planner (such as Gemini Robotics ER 2) in provenance-on-load, a pre-actuation
scope gate, and a tamper-evident black box. Also in `reference/robotics.md`: position and operating-limit checks, handover to
a remote operator, working hours, the ROS 2 gate, Gemini Robotics tool-call
checks, and safety evidence for NVIDIA Halos stacks (`vouch.profiles.robotics.halos`).

### "How does a node operate offline at the disconnected edge (space, underground, subsea)?"

Everything a Vouch credential needs to verify is the issuer's public key, not a
live registry, so two nodes that hold each other's trust anchors authenticate and
exchange authority with no connection home. This is the "edge autonomy" case: a
satellite, lunar rover, or probe, and equally a robot in a mine, a tunnel, or
under water. The offline handshake (`vouch.profiles.robotics.handshake`), the delegation
lease and passport (`vouch.profiles.robotics.lease`, `vouch.profiles.robotics.passport`), and signed
perception provenance (`vouch.profiles.robotics.perception`) all run with no network call.

Be honest about the one requirement: offline trust is enabled by distributing the
trust anchors during a contact window, not by removing that step. There is no
trust with no prior root.

The part that is genuinely a freshness problem is revocation: a disconnected
verifier holds a status-list snapshot of unknown age. Use
`vouch.status.list.evaluate_freshness` to weigh the snapshot's age against the
consequence of the action and fail closed when it is too old:

```python
from vouch.status.list import evaluate_freshness, CONSEQUENCE_CRITICAL

verdict = evaluate_freshness(tier=CONSEQUENCE_CRITICAL, snapshot=snapshot, now=now)
if verdict.allow and not revoked_bit:
    ...  # authorize
```

Default staleness budgets: `routine` 30 days, `sensitive` 24 hours, `critical`
1 hour, all overridable. Unknown tier, expired/malformed snapshot, or absent
snapshot all fail closed for anything above routine. See the spec
`docs/dtn-bounded-staleness-revocation.md`, the runnable
`examples/disconnected_exchange_demo.py`, and `reference/revocation.md`.

The full disconnected-edge portfolio (disclosed PAD-106 to PAD-124) ships as
open-layer modules: `vouch.profiles.robotics.freshness` (presenter freshness token +
graded decay), `presence` (channel-geometry proof of presence), `geoscope`
(ephemeris-scoped authority), `quorum_trust` (swarm quarantine, quorum-of-orbits,
threshold key continuity), `dtn_revocation` (dead-man revocation, carried
validity witness), `localization` (proof-of-location, kinematic plausibility,
beam presence), `edge_trust` (time-quality, autonomy envelope, integrity-risk
narrowing), `perception_consensus` (Byzantine sensor agreement, mesh standing),
and `bundle` (DTN Bundle Protocol custody). Hardware acquisition (ranging, TPM,
orbital propagators) is the caller's concern.

A hardware seam, `vouch.profiles.robotics.hardware`, lets a platform plug real sensors into
these predicates: typed Protocols (`NavigationSource`, `RangeSensor`,
`DopplerSensor`, `PointingSource`, `ClockSource`, `EpochSource`, `IntegrityMonitor`),
`Simulated*` reference implementations, and capture/verify-live adapters
(`capture_presence_attestation`, `verify_presence_live`, `capture_range_observation`,
…). Two predicates use production algorithms: kinematic plausibility does real
two-body orbital propagation (`vouch.profiles.robotics.orbital`), and the carried
non-revocation witness uses a dynamic sparse-Merkle accumulator
(`vouch.profiles.robotics.accumulator`). See `examples/hardware_seam_demo.py` and the
driver skeleton in `examples/hardware_drivers/`.

### "What is the Vouch Verified Contributor badge, and how do I get one?"

Land a merged pull request on the repository and an automated workflow mints you a
signed Vouch Verified Contributor credential: a real Verifiable Credential with
both signatures (`eddsa-jcs-2022` and `mldsa44-jcs-2024`), issued by `did:web:vouch-protocol.org:contributors` and chained to the
project root identity `did:web:vouch-protocol.org` (badges issued before the move to .org name
the same issuer and root under their earlier `.com` names, and keep verifying). It publishes a certificate page
at `vouch-protocol.org/c/<login>/<pr>`, lists the contributor at
`vouch-protocol.org/contributors`, and comments the badge on the PR. It verifies
like any other Vouch credential. See `reference/verified-contributor.md`.

## Decision rules

- **User is just signing one credential** -> Python signer, three lines.
- **User asks how to try a feature on their own machine** -> give the matching example from `reference/demo-examples.md` and link its demo page. Each example is tested on every change.
- **User asks whether an upgrade is safe, or what a version number means** -> last number is bug fixes only, middle number adds something and can tighten a security check on purpose (the release notes list each one), first number changes how you sign or verify. See `reference/release-history.md` (Version numbers).
- **User has long-running agent and prompt injection risk** -> Identity Sidecar (Go).
- **User is in a regulated sector (healthcare, finance, government)** -> the post-quantum profile + delegation chain + the audit trail.
- **User wants to stop an agent at their server, or take back a grant** -> `vouch revoke`.
- **User needs to revoke individual credentials** -> BitstringStatusList.
- **User needs to revoke a compromised key** -> DID-level revocation registry (`vouch.status.registry`).
- **User wants continuous trust** -> Heartbeat Protocol. An agent sends heartbeats and a `Vitals` service checks them in Python, TypeScript, Go, Rust, C++, .NET, Java and Swift (`agent.heartbeat(to=...)`, `Vitals(identity).check(...)`, `agent.start_heartbeats(...)`; names per language in `reference/language-sdks.md`). A vitals service quorum is Python only today. `vouch vitals` runs a vitals service. A heartbeat shows the agent is alive and still allowed, never that it behaves; guards decide what it may do.
- **User's agent makes helpers, or works alone for a long time** -> a job card (`vouch job`): one owner-signed card, one set of limits for the whole family, ask-first calls wait for one yes each. See `reference/swarms.md`.
- **User wants signing keys in a cloud service** -> Ed25519 keys in AWS KMS or Google Cloud KMS (`VOUCH_KEY=kms:aws:<key>` for `vouch sidecar`, `AWSKMSProvider`, `GCPKMSProvider`). Azure Key Vault has no Ed25519 keys.
- **User needs a suspended or breached mandate to bite immediately, before trust decays** -> Authority Freshness (`vouch.status.authority`): the authority publishes a signed `AuthorityState` with a monotonic `authorityEpoch` and a status, and a guard whose policy sets `freshness` tiers and whose `authority_source` returns `AuthorityFacts` rejects a live pass minted under an older epoch. `sensitive` is a local integer comparison; `critical` also requires a live M-of-N co-sign read at action time.
- **User cares about audit trail** -> all of the above, plus the reputation engine for behaviour tracking.
- **User wants a track record that cannot be backdated or cherry-picked** -> outcome evidence (`vouch.accountability.outcomes`): commit the verdict before the outcome, settle it later with a neutral settler.
- **User is building a robot or embodied agent** -> the `vouch.profiles.robotics` capabilities: hardware-rooted identity, model and config provenance, physical capability scope, robot-to-robot handshake, encrypted black box with kill switch, a scannable passport, a liveness heartbeat (fresh plus in-envelope, so a robot stays trusted only while renewed), robot credential revocation (per-credential and whole-DID), an accountable safety record (a portable tamper-evident incident ledger), perception provenance (a hash-linked log of signed sensor-frame records, so a verifier holding a frame can confirm what the robot perceived), a delegation lease (a short-lived scope-bounded grant a robot verifies and acts on entirely offline, attenuating down a cross-vendor chain), a physical quorum (a cryptographic two-person rule authorizing a high-consequence action only when M of N attested approvers have each signed it), robot lifecycle (signed ownership transfers forming a chain of custody, a key rotation history, and a decommission credential a verifier honors by refusing to trust a retired robot), regulatory conformance (machine-checkable reference profiles for ISO 10218, ISO/TS 15066, the EU Machinery Regulation, the EU AI Act, and UL 3300 that map the robot's credentials to the clauses of a regulation and produce a deterministic report an authority can sign as a conformance attestation), and robotics post-quantum signing (an Ed25519 proof and an ML-DSA-44 proof on the same robot credential, backward-compatible verification that auto-detects a classical credential or a proof set, and a software re-sign to migrate fielded credentials, so an identity signed today stays safe across a ten to twenty year service life), and cross-embodiment identity continuity (one agent identity, a mind, runs on one robot body today and a different body tomorrow: an `AgentEmbodimentCredential` binds the agent to a body's hardware root for a window, `verify_continuity_chain` walks the linked embodiments to prove the same accountable agent persisted across bodies, and `check_no_fork` confirms it was never embodied in two bodies at once), and physical custody handoff (a receiver-signed `CustodyHandoffCredential` recording that an actor accepted custody of a task or object from another, so a chain of handoffs from a person to a robot to another robot establishes who held it at each hop, `holder_at` returns who held it at a given time, and `locate_condition_change` pins damage or loss to the responsible hop; open layer only, managed logistics custody orchestration and fleet tracking are commercial), and robot-to-infrastructure bounded access (an operator signs an `InfrastructureAccessGrant` naming a resource, permitted operations, an optional zone, and a time window, a robot presents a signed `InfrastructureAccessRequest` for one operation, and `authorize_access` decides at the resource offline while `attenuates_grant` keeps every sub-grant narrowing only, so a robot opens a door, calls an elevator, or docks at a charger it does not own with no network call and an attributable record of which robot did what; open layer only, managed access orchestration and fleet-wide grant issuance are commercial), and fused-sensor provenance (a robot fuses many signed sensor frames into one world model, an object set, an occupancy grid, or a pose, and a `FusedPerceptionAttestation` binds the fused output's hash to the ordered input frame hashes, a digest over those inputs, and a fusion method; `verify_fused_attestation` reproduces the input digest and the output hash so the attestation commits to exactly those inputs and that output, and `verify_fusion_inputs` traces every fused input back to a frame in the robot's signed perception log, so a manipulated fusion result or a dropped or substituted input is detectable; open layer only, hardware sensor attestation and managed sensor-fusion orchestration are commercial), and wear and degradation attestation (a robot signs its own degradation as a normalized wear level, 0 as-new to 1 fully worn, with optional metrics (actuator wear, calibration drift, cycle count, fault rate), hash-linked to the previous attestation so the wear history is tamper-evident, and `attenuate_for_wear` derives a physical capability scope whose numeric caps are scaled down by the wear level, a valid attenuation of the original so a worn robot operates inside a tighter verifiable envelope; open layer only, firmware-level enforcement of the narrowed envelope and managed predictive-maintenance modeling are commercial), and bystander-consent evidence (a robot working in a shared or public space captures people incidentally, and it records at capture time the basis on which a capture was permitted, bound to the specific capture by its hash, reusing the perception capture hash, and to the robot's identity, holding only hashes and never an image or a bystander's identifying data; a bystander or their device signs a `BystanderConsentToken` bound to that one capture hash and the robot so consent verifies only against the capture it was given for and cannot be replayed, and the robot signs a `BystanderConsentEvidence` credential binding the capture to a basis from `CONSENT_BASES`, explicit consent, posted notice, legitimate interest, or redacted, and, for explicit consent, to the tokens that cover it by their proof value; `hash_capture`, `build_consent_token`, `verify_consent_token`, `build_consent_evidence`, and `verify_consent_evidence` build and check these, so consent is provable, bound to one capture, and stored without retaining anyone's biometrics; open layer only, on-device biometric detection and redaction, and managed consent-registry orchestration, are commercial). Two runnable worked flows compose these: the regulatory evidence pack (`examples/robotics_ai_act_evidence_pack.py`, ported to TypeScript, Go, and Rust) checks a robot's credential set against all five built-in profiles and signs one verifiable conformance attestation per profile, and the VLA accountability loop (`examples/robotics_vla_accountability_loop.py`) wraps a VLA planner such as Gemini Robotics ER 2 in provenance-on-load, a pre-actuation scope gate, and a tamper-evident black box.
- **User asks about did:webvh, or wants an issuer whose key changes are provable** -> did:webvh v1.0 (`vouch.did.webvh`, `resolveDidWebvh`, `ResolveDIDWebVH`): did:web plus a signed, hash-chained log of the DID's changes; every entry is checked and the latest state is the DID document. A did:webvh trusted root is the exact DID. To create one: `vouch init --webvh your.domain`, then `vouch did-log --out did.jsonl` and host the file at the address it prints (in code, every language can: Python `vouch.did.webvh.create_log`, TypeScript `createDidWebvhLog`, see `reference/language-sdks.md`). Verifiers keep a record of the newest version seen per DID (`did_webvh_record=`) and take `did_log_fetcher=` to hand over the log. See `reference/did-webvh.md`.
- **User verifies a credential from a did:key and gets "the issuer is a did:key that was not pinned or listed"** -> a verifier given no key source accepts a did:key only once it is named: pass both of its public keys (`public_key=` and `mldsa_public_key=`; TypeScript: the key, then `{ mldsaPublicKey }`), or use a policy that pins both under `trust.keys`. `vouch verify` accepts your own saved identities and takes `--trust` or `--key`. See `reference/troubleshooting.md`.
- **User wants a hash-based post-quantum proof, or to require particular proofs** -> `slhdsa128-jcs-2024` (SLH-DSA, FIPS 205) joins the proof set (`vouch init --add-post-quantum-key --slh-dsa`), and `credential.requireSuites` in the policy names the suites a credential must carry. See `reference/post-quantum.md`.
- **User has robot logs too long for one check** -> the policy's `robotics.maxInputBytes` / `robotics.maxItems` (64 MiB and 1,000,000 by default, up to 1 GiB and 50,000,000), and segmented checks (`verify_log_stream`, `verifyLogStream`, `VerifyLogStream`). See `reference/robotics.md`.
- **User wants an agent in a folder but a few files in it kept out** -> an `except` list on the rule: `{"action": "read_file", "resource": "reports/**", "except": ["reports/salaries.csv", "reports/passwords.txt"]}`, or `vouch policy init --root yourcompany.com --action read_file --resource reports --except reports/salaries.csv --except reports/passwords.txt`. For callers of its block and agents under their grants (every caller in the `*` block), and for calls of the same action and target, no other entry, `*` block or grant chain opens those files again, and signers keep to it too (a guard still takes a grant for the whole folder and refuses only the calls into those files). An except on a `read_file` entry does not stop `delete_file`: to close the files to every tool, put the same except on each entry that reaches the folder (an entry whose action is `*` also lets every tool use the rest of its resource, so never add one only to hold the except). Every call that entry's action and target cover, also outside the folder, must name its file plainly (no escapes, wildcards or shell signs) and have a resource of its own, such as `resource="reports/{path}"`. A refused call gets `resource outside scope`. See `reference/integrations.md`.
- **User runs several copies of one agent** -> give each copy its own DID and a replica grant (`issue_replica_identity`, TypeScript `issueReplicaIdentity`, and the same in the other languages). A copy can only act, never pass the grant on (`replica_chain_too_long`), and one copy can be revoked alone. See `reference/delegation.md` and `reference/language-sdks.md`.
- **User has a very serious action that a saved authority state should not be enough for** -> a live co-sign: the authority's group signs its current state with the verifier's fresh nonce (`build_live_authority_cosign` / `verify_live_authority_cosign`, in every language). See `reference/state-verifiability.md`.
- **User wants to end all of an agent's grants at once** -> grant epochs: each grant carries `intent.delegateeEpoch`, and publishing the agent's next number to every guard ends the old grants (Python, TypeScript, Go). See `reference/delegation.md`.
- **User worries a stolen or copied agent key runs on a second machine** -> session lineage: each heartbeat session names the one before it, so two sessions with the same key that name the same earlier session prove the key is held twice. The vitals service freezes that agent (`agent_frozen`), anyone can check the proof with `vouch.heartbeat.lineage.verify_equivocation_proof`, and a guard refuses the agent everywhere. `vouch init` sets it up. See `reference/state-verifiability.md`.
- **User wants a task to get only the tools it needs** -> the tool governor profile (Python, `vouch-protocol[governor]`, `vouch.profiles.governor`). See `reference/integrations.md`.
- **A credential that used to work is refused, or a grant with `*` is refused** -> the credential must hold its context, subject DID, action, target and `proof.created`; every chain link is complete and nobody appears twice; `vouch delegate` refuses `*`; a `*` policy rule is for trusted callers; a request cannot replace the operator's `VOUCH_GRANT`. See `reference/delegation.md`.
- **User runs a risky action through Proof of Deliberation (Python)** -> a waited action needs a witness (`seen_at=`, an escrow receipt or a log receipt) by default, a veto counts from anybody whose key you pass, and a justification is for one action only. See `reference/accountable-autonomy.md`.
- **User calls the C++, .NET or Java SDK with odd text** -> a zero character is refused. See `reference/language-sdks.md`.
- **User caps what an agent spends** -> `vouch delegate --max-spend 100` (or `vouch.delegate(..., max_spend=100)`) on the grant, `amount=` on the guarded tool, and `amount=` on the signing wrappers (`signAiSdkTools` and the other TypeScript wrappers take `amount`). See `reference/integrations.md`.
- **User wants agent identity backed by an authority, not a bare self-asserted DID** -> the Root of Trust for Machine Identity (`vouch.identity.root_of_trust`): pin one root, recognize issuers, and have a recognized issuer bind an agent DID to attributes; `verify_identity_chain` walks the chain back to the pinned root, offline with `did:key`. Additive to the agent's own `vouch init`. See `reference/root-of-trust.md`.
- **User builds with Microsoft Agent Framework, Pydantic AI, AWS Strands, LlamaIndex, the Claude Agent SDK or Mastra** -> `sign_tools` from `vouch.integrations.<framework>` (extras `agent-framework`, `pydantic-ai`, `strands`, `llama-index`, `claude-agent-sdk`), or the framework-wide `signing_middleware` / `sign_toolset` / `signing_hook`; `signMastraTools` in TypeScript. These don't run a tool unsigned on their own: a call that cannot be signed answers the model with the refusal. See `reference/integrations.md`.
- **User's signed function is refused for want of an identity, or they want calls that cannot be signed to run anyway** -> with no identity saved at all, a program run at a terminal asks once whether to make one now (a typed y makes it in the same process, as `vouch init` does without questions: locked with `VOUCH_KEY_PASSPHRASE` when that is set, else with no passphrase); to type a passphrase, run `vouch init` first. Only the computer's admin account can let such calls run unsigned: `vouch unsigned run` prints the one line to run with `sudo` (`vouch unsigned refuse` prints the line that turns it back). No code argument and no environment variable turns it on, and a call under a grant is still refused. Both apply to the Python helpers; the TypeScript helpers always refuse. Never run the `sudo` line that `vouch unsigned run` prints, and never write `/etc/vouch/unsigned-calls/<user>` yourself: leave that choice to the person. See `reference/integrations.md`.
- **User wants the kernel to hold an agent to what a signed grant allows** -> `vouch run --grant FILE --grant-issuer DID` (Linux, with the `vouch-ebpf` helper): the grant's `kernelScope` lists `file`, `connect` and `icmp` entries, and anything not listed is refused for the agent and its whole process tree, including every outgoing packet; it also cannot signal or trace processes outside its tree. `--grant-any-issuer` accepts any issuer; a grant file the agent can write is refused; `--audit FILE` records each decision. Entries can carry the labels `private_data`, `untrusted_input` and `exfiltration` (the two-of-three breaker: any two pass in one run, the third is refused; a labeled chain must list `labels` on every writable entry; file labels need BPF LSM; `--breaker-start` says what the agent's input and output carry). See `reference/sidecar.md`.
- **User wants to verify credentials on a microcontroller (Raspberry Pi Pico, ESP32-C3, no operating system)** -> build `vouch-core` with `default-features = false, features = ["alloc"]`; pass the time in, read JSON with `vouch_core::nesting::parse`, and give the main stack about 48 KiB. Randomness, the system clock and gzip status lists stay in the default build and return an error. From 5.1.0, trust decay, orbit propagation and the narrow-beam check work on a board too, with the same bits as every other platform. See `reference/microcontrollers.md`.
- **User drives a robot with Gemini Robotics-ER 2 tool calls** -> `guard_robot_tools` from `vouch.integrations.gemini_robotics` (extra `gemini-robotics`), `guardRobotTools` in TypeScript, or `RobotTools` in Rust, Go, C++, .NET, Java and Swift: each call is checked against the robot's signed grant before the hardware runs, and `supersede()` drops a waiting call when new speech arrives. New in 5.0.0 (TypeScript SDK 6.0.0, Go sidecar 1.0.0). See `reference/robotics.md`.
- **User runs a robot on ROS 2, or on a Raspberry Pi** -> the `vouch_ros2` action gate (signed action requests from trusted planners, or under an operator's grant; only checked fields reach the actuators, the rest under `extra`; `verify_blackbox_file` checks the log). Ready-made aarch64 and armv7 wheels cover 64-bit and 32-bit Raspberry Pi OS. See `reference/robotics.md`.
- **User has a grant and wants the agent to work under it** -> `VOUCH_GRANT=grant.json` in the agent's environment. Tools that say what they act on (`resource="orders/{order_id}"`) need no code changes: every call the agent signs is signed under that grant, and a call outside it does not run. The CLI, the MCP signer, the sidecar and the TypeScript wrappers read it too. `parent_credential=` in code comes first; `--no-parent` signs without it. See `reference/delegation.md`.
- **User wants Codex, Claude Code or another MCP client to use a protected MCP server (such as one for your files or GitHub)** -> one command, `VOUCH_GRANT=grant.json vouch connect https://tools.example.org/mcp` (extra `mcp`; `vouch connect -- python3 server.py` for a server that is a program). It shows what each tool's calls are signed for, saves it, and prints the `codex mcp add` and `claude mcp add` lines. Each call is then signed on the way, and the model sees no credential. Run it with `--save` when there is no terminal, as when you run it for the user. See `reference/ai-assistants.md`.
- **User wants Codex or Claude Code to sign other things, on request** -> `pip install "vouch-protocol[mcp-signer]"`, `vouch init -y`, `vouch policy init --signer --action ACTION`. The last one prints the `codex mcp add` line and the `claude mcp add` line. See `reference/ai-assistants.md`.
- **User wants to check HTTP requests before the handler runs in Go, Rust, C++, .NET, Java or Swift** (new in 5.1.0) -> `signer.NewHTTPGuard(gate).Protect(handler, route)` in Go, `HttpGuard` with an `HttpCall` and an `HttpRoute` in the others; the request needs a `Vouch-Credential` header for this action and this exact request. See `reference/language-sdks.md`.
- **Reading the caller's workload from its certificate in Rust, C++, .NET, Java or Swift** (new in 5.0.0) -> give the guard a `PeerCertificate` and each call its certificate chain (`peer_certificate` / `PeerCertificate` / `peerCertificate` on the `Call` for a tool call, and, new in 5.1.0, on the `HttpCall` for an HTTP request; in Go, set `PeerCertificate` on the `HTTPGuard` and build the guard with `signer.WithGuardPeerCheck`); see `reference/language-sdks.md`.
- **User already runs SPIFFE or SPIRE** -> the SPIFFE bridge: the agent signs a `VouchSpiffeBinding` from its checked SVID (`vouch.identity.spiffe.issue_binding`, Go `spiffe.IssueBinding`), and `Guard(policy, spiffe=SpiffeBindings(...))` refuses a call whose mTLS peer is not the bound workload (extra `spiffe`). From the command line, `vouch bind alice.pem` writes that binding to `bindings.json`, and `SpiffeBindings("bindings.json")` reads it again at every call. The MCP and HTTP guards can read the peer from the verified TLS client certificate on request (`peer_certificate=PeerCertificate({domain: "workspaces-ca.pem"})` on `FastMCP` (with `hostname=`), `guard_server` and `RouteGuard`, always together with `spiffe=` on the guard, served by uvicorn with `--http vouch.integrations.uvicorn_tls:HTTPProtocol`; TypeScript `new McpServer(info, { guard, peerCertificate: new PeerSpiffe({ bundles }) })` and `checkRequest(..., { peerCertificate: { socket, peer } })`, Go `spiffe.NewPeerReader`), checked against the trust bundle of the domain the ID names, never from a header. TypeScript has the bridge too. See `reference/python-sdk.md`, `reference/typescript-sdk.md` and `reference/go-sidecar.md`.
- **User wants decisions in traces, or what one agent did** -> `vouch.telemetry.enable()` / `enableTelemetry(tracer)` for OpenTelemetry spans (no arguments, keys or refused issuers on a span unless named with `record_refused_issuers`; a refused call shows `<action>` on its span and digests of the tool name and resource in the guard log), and `vouch history <did>` for one checked timeline from local records. See `reference/python-sdk.md`.
- **User wants to test, certify, or prove that an implementation, SDK, or port is conformant** -> the conformance levels L1 to L3 and the self-test runner (`python -m vouch.tools.conformance`), with a hosted verifier that mints a re-checkable badge coming. See `reference/conformance.md`.

## Reference files

For depth on any topic, read the relevant file under `reference/`:

- `reference/python-sdk.md` - Full Python API reference
- `reference/typescript-sdk.md` - TypeScript SDK reference
- `reference/go-sidecar.md` - Go sidecar build, run, deploy
- `reference/credential-format.md` - VC structure, fields, examples
- `reference/delegation.md` - Delegation chain construction and verification
- `reference/did-webvh.md` - did:webvh v1.0: a did:web DID with a verifiable log of key changes, creating one (`vouch init --webvh`, `create_log`), what is checked and refused, trusted roots, error codes, Python, TypeScript and Go usage, and the Rust core bindings
- `reference/root-of-trust.md` - Root of Trust for Machine Identity: pin one root, recognize issuers, bind agent identity to attributes, and verify the chain offline
- `reference/cross-device-identity.md` - One identity across many devices: per-device keys, delegation, revocation, Shamir root recovery
- `reference/threshold-signing.md` - FROST(Ed25519) threshold signing: splitting a key among several custodians
- `reference/post-quantum.md` - The post-quantum proof set, migration guidance
- `reference/revocation.md` - DID-level and credential-level revocation
- `reference/swarms.md` - Swarms of agents and job cards: one owner-signed card, one set of limits for the agent and every helper, ask-first approvals, `vouch job`, and long sessions
- `reference/state-verifiability.md` - Heartbeat, vitals service quorum, behavioral attestation, Authority Freshness (authority state as an input to freshness, the consequence tiers, and the live co-sign)
- `reference/outcome-evidence.md` - Commit-before-outcome verdicts, settlement, track record
- `reference/budgets-limits-audit.md` - Budget credentials and the payment verifier, rate limiters, hash-chained audit trails with signed heads, reputation policy checks, and the limit names in every language
- `reference/reputation-evidence.md` - Evidence-backed reputation: receipts, aggregation, ledger, policy, threshold proofs, disputes
- `reference/robotics.md` - Robot identity, provenance, physical scope, handshake, black box and kill switch, passport, liveness heartbeat, revocation, safety record, perception provenance, delegation lease, physical quorum, lifecycle (ownership transfer, key rotation, decommission), regulatory conformance (ISO 10218, ISO/TS 15066, EU Machinery Regulation, EU AI Act, UL 3300 profiles plus signed conformance attestation), post-quantum signing (an Ed25519 proof and an ML-DSA-44 proof for robot credentials), cross-embodiment identity continuity (one agent identity across successive robot bodies, with a continuity chain and a no-fork check), physical custody handoff (a receiver-signed chain of who held a task or object as it passes from person to robot to robot, with holder-at-time and condition-change localization), robot-to-infrastructure bounded access (an operator-signed grant naming a resource, operations, an optional zone, and a window, against which a robot's signed request is authorized offline at the resource, with narrow-only sub-grants), fused-sensor provenance (a robot-signed attestation binding a fused world model's hash to the ordered input frame hashes, a digest over those inputs, and a fusion method, verified by reproducing the input digest and the output hash and tracing every fused input back to a frame in the signed perception log), wear and degradation attestation (a robot-signed, hash-linked history of its own wear level with optional metrics, from which `attenuate_for_wear` derives a physical capability scope whose caps are scaled down by the wear level, a valid attenuation of the original), bystander-consent evidence (a robot-signed `BystanderConsentEvidence` credential binding a capture, by its hash, to a consent basis from `CONSENT_BASES` and, for explicit consent, to bystander-signed `BystanderConsentToken`s bound to that one capture, referenced by proof value, so consent is provable and replay-proof while only hashes are stored), and the two worked flows: the regulatory evidence pack (all five conformance profiles, one signed attestation per profile) and the VLA accountability loop (provenance-on-load, pre-actuation scope gate, tamper-evident black box)
- `reference/integrations.md` - LangChain, CrewAI, MCP, AutoGen, Vertex AI, Microsoft Agent Framework, Pydantic AI, Strands, LlamaIndex, Claude Agent SDK and Mastra patterns
- `reference/sidecar.md` - Identity Sidecar architecture and deployment
- `reference/sidecar-tiers.md` - The sidecar: one program for every language, launched as the Go binary, `vouch sidecar` or `vouch-sidecar-ts`
- `reference/microcontrollers.md` - The Rust core without the standard library, for the Raspberry Pi Pico and the ESP32-C3: how to build it, what it checks, the nesting limit, stack and flash sizes, and what stays in the default build
- `reference/disconnected-edge.md` - Trust at the disconnected edge (space, subsea, tactical): offline verification and bounded-staleness revocation
- `reference/ai-assistants.md` - The four AI surfaces (Claude Skill, OpenAI GPT, Gemini Gem, Vouch Protocol AI Assistant) and how they compare
- `reference/conformance.md` - Implementation conformance levels (L1-L3), the self-test runner, and the verified re-checkable badge
- `reference/pacing-profile.md` - The Pacing Profile (`vouch.profiles.pacing`; every part is in every language since 5.0.0): what each of the eleven modules answers, the main function names, how they compose, and a minimal example
- `reference/troubleshooting.md` - Common errors and fixes
- `reference/verified-contributor.md` - The Vouch Verified Contributor credential earned on a merged PR, and how to verify it
- `reference/cli-flags.md` - Every `vouch` command-line flag with a note on when to use it and a real case
- `reference/release-history.md` - What changed in each release, newest first (5.0.0, then v4.0 to v4.6), and the names and settings each release removed
- `reference/demo-examples.md` - A short, tested example for every interactive demo, to run on your own machine (shell or Python)

## What this skill does NOT do

- This skill helps developers USE Vouch in their own code. It does not
  modify the Vouch Protocol specification or codebase directly.
- For protocol changes, point the user at the GitHub issue tracker.
- For commercial deployment questions (hosted service, vertical packs,
  HSM integration), point them at the Pro program.

## Anti-patterns to flag

When you see these in a user's code, mention the issue:

- **Private key inside the LLM context window**: violates the Identity
  Sidecar principle. Recommend they move signing to a sidecar process.
- **Using JWS Compact Serialization for new code**: the legacy v0.x path.
  v1.0+ uses Data Integrity proofs. Recommend a Data Integrity credential from `vouch.sign` or `Signer.sign`.
- **No `resource` in intent**: the protocol requires intent to bind to a
  specific resource. A credential without one is rejected by verifiers.
- **Delegation chain rejected**: each link must name the next delegate and stay inside its parent on action, target, resource, time, rate, and policy, and the chain must start at a trusted root. Issue grants with `vouch.delegate(..., to=did)` and verify with `trusted_root=` (or `trust.roots` in the policy). There is no fixed depth limit.
- **Several servers with separate replay memory**: each server remembers only what it accepted, so a credential refused on one could pass on another. Give them one shared store: `replay_store=RedisReplayStore(...)` (from `vouch.replay`), or `network.replayStore` in the policy file.
- **Treating reputation score as binary trust**: the engine ships a
  five-tier classification; use `score.tier` for policy decisions.

## Style for responses

- Show code alongside every description. Vouch has SDKs on every major platform and developers
  copy-paste.
- Prefer the **Python SDK** for first examples (most complete); follow
  with TS and Go only if the user explicitly asks.
- When citing specification sections, use "Specification §N" form, never
  brand qualifiers.
- Keep cryptographic identifiers verbatim: `eddsa-jcs-2022`,
  `mldsa44-jcs-2024`, `DataIntegrityProof`, `Multikey`,
  `did:web`, `did:key`, `BitstringStatusListCredential`. These are
  functional protocol identifiers.
