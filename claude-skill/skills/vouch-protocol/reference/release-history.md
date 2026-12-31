# Release History

This page lists what changed in Vouch Protocol, newest first. Use it to answer
"what's new" and "when did this change" questions.

Each entry is one version of this knowledge set (the version the AI assistants show
as "Version: v4.x"). Earlier releases are described in the CHANGELOG in the
repository.

A setting or name that a release removed is gone. Don't suggest it.

## Version numbers

Every Vouch Protocol package has three numbers, like 4.4.1. Read them from the
right:

- Last number (4.4.0 to 4.4.1): fixes. Bug fixes, security fixes, clearer
  messages, and support for newer versions of tools Vouch Protocol already works
  with. Nothing you wrote should need to change. A security fix can make a check
  stricter, and the release notes list every such change.
- Middle number (4.3 to 4.4): new things to use, such as a new command, function
  or option. New things wait and ship together, about once a month at most.
- First number (4 to 5): a change you must act on. Your own code or files need a
  change to keep working. This is rare. Plan the upgrade.

Each package keeps its own number, and only a package that changed gets a new
one. 5.0.0 shipped as Python 5.0.0, TypeScript SDK 6.0.0, mcp-guard 5.0.0 and
Go sidecar 1.0.0. Every other package shipped as 5.0.0. 4.4.1 shipped as Python
4.4.1, TypeScript SDK 5.4.1 and mcp-guard 4.4.1. 4.4 shipped as Python 4.4.0,
TypeScript SDK 5.4.0 and sidecar 0.8.0.

What 5.0.0 changed: post-quantum signatures are now the default. Every new
identity has two keys, Ed25519 and ML-DSA. So tool calls, grants, job cards,
reasoned actions and robot credentials carry two signatures by default, and the
checks ask for both. These still carry one Ed25519 signature: calls made under a
job card, budgets, pacing and reputation records, audit exports, outcome records,
capabilities, authority states, and media records outside C2PA. The credential
inside a C2PA file carries two. It also added job cards, an
audit trail by default and every feature in every language. Each thing now has
one name.

Why 5.0? You have to act to keep working. Each saved identity needs both keys:
run `vouch init`, and it tells you what to do. Then pin both keys of each signer
you trust in your policy file. Old second names are gone too. The CHANGELOG's
"Upgrading from 4.x" section lists every step.

What 4.4.1 changed: it works with the newest MCP (the 2.x MCP SDKs for Python
and TypeScript), and a signed function no longer runs unsigned. When a call
cannot be signed, it stops with `SigningRefusedError` and says why. At a
terminal the first such call offers to create an identity. Code that counted on
running unsigned, such as a test with no identity, needs `vouch init` or
`VOUCH_KEY`.

Why 4.4? It added new commands, so it isn't 4.3.1. Signing and verifying work
the same way, so it isn't 5.0. The CHANGELOG starts with what to look through
before you upgrade a server that checks calls.

4.3 changed signed output: a did:key signer names its key the way the did:key
method does, and every proof carries a copy of the document's `@context`. It also
made four robotics checks stricter:

- geoscoped grants need `valid_seconds`
- wear histories need a fresh newest reading
- `verify_ownership_chain` needs the robot's custody head (or `history_only=True`)
- a safety summary without its ledger needs a trusted issuer

Recommend pinning to the middle number:

- `pip install "vouch-protocol~=5.0.0"` (accepts 5.0.x)
- `npm install @vouch-protocol-official/sdk@~6.0.0` (accepts 6.0.x)

Upgrade verifiers before signers. Pacing records and escrow receipts from a 4.3
signer need a 4.3 verifier. A 4.3 server accepts calls and grants signed on 4.4,
but it does not read the list that `vouch revoke` writes. If it asks for a
post-quantum signature, the status list needs `post_quantum=True`.

## v4.6

This version covers Vouch Protocol 4.4.

- Rules for a server in one command: `vouch policy init --root yourcompany.com`
  writes a policy that works as it is. `vouch policy init --signer --action
  ACTION` writes what this machine may sign.
- An agent gets its permission from a file: `VOUCH_GRANT=grant.json python3
  agent.py`. Every call it signs is then signed under that grant, and a call the
  grant does not cover does not run.
- Stop an agent with one command: `vouch revoke AGENT`, in the folder of the
  server's policy. From the next call on it is refused, with no restart.
- Take a grant back on every server: give it with `vouch delegate --status-list
  URL`, and run `vouch revoke grant.json` later.
- Codex, Claude Code and other AI assistants can use a protected MCP server (such as one for your files or GitHub):
  `VOUCH_GRANT=grant.json vouch connect ADDRESS`, once.
- A tool says what a call acts on (`resource="reports/{path}"`) and what it
  spends (`amount="amount"`), so a grant can cover a path and hold a spending
  limit.
- A server can check which workspace a call came from (SPIFFE), with one small
  file that `vouch bind` writes.

## v4.5

This version covers Vouch Protocol 4.2.

- Kernel enforcement from a grant: `vouch run --grant FILE --grant-issuer DID`
  has the Linux kernel hold the agent to what the signed grant lists: files,
  connections, pings (`icmp` entries) and packets. It also refuses signals and
  tracing of processes outside the agent's tree. The `vouch-ebpf` helper does the
  work. A grant file the agent can write is refused, and `--audit FILE` records
  each decision.
- Microcontrollers: `vouch-core` builds without the standard library for the
  Raspberry Pi Pico and the ESP32-C3. It verifies credentials, canonicalizes
  JSON, checks grant chains and robot commands, and gives the same answers as
  the default build.
- Guard adapters can read the mTLS peer's SPIFFE ID from the TLS connection.
  They need the trust bundle of each trust domain you accept (Python
  `PeerCertificate`, TypeScript `peerCertificate`, Go `spiffe.NewPeerReader`).
  TypeScript gets the SPIFFE bridge too.
- The remaining protocol rules run on the shared Rust core in Python,
  TypeScript and Go: Data Integrity proofs, protocol times, the root of trust,
  identity recovery and status lists. Every SDK writes the same status list
  bytes.
- A raw ML-DSA-44 public key is always read as the key, so post-quantum robot
  credentials verify under every key.

## v4.4

- Signed tool calls in Microsoft Agent Framework, Pydantic AI, AWS Strands
  Agents, LlamaIndex and the Claude Agent SDK.
  - Install the extras `agent-framework`, `pydantic-ai`, `strands`,
    `llama-index` or `claude-agent-sdk`.
  - Then use `sign_tools`, or the framework-wide `signing_middleware`,
    `sign_toolset` or `signing_hook`.
  - In TypeScript, Mastra tools are signed with `signMastraTools`.
  - These wrappers never run a tool unsigned. A call that can't be signed answers
    the model with the refusal.
- The ROS 2 action gate (`vouch_ros2`). It checks signed action requests from
  trusted planners, or under an operator's grant. It passes only checked fields
  to the actuators (the rest arrive under `extra`). It remembers accepted
  requests across restarts, and `verify_blackbox_file` checks its black box.
- Ready-made armv7 wheels for 32-bit Raspberry Pi OS, next to the aarch64 ones.
- The SPIFFE bridge (`vouch.identity.spiffe`, the `spiffe` extra, the Go
  `spiffe` package) ties an agent DID to its workload's SPIFFE ID.
- OpenTelemetry spans (`vouch.telemetry.enable`, `enableTelemetry`). A span
  leaves out arguments, keys and refused issuers, unless they're named with
  `record_refused_issuers`.
- `vouch history <did>` shows one agent's checked timeline from local records.

## v4.3

- The robotics profile and status lists run on the Rust core in every language,
  with one robotics entry point (`roboticsCall`, `vouch_robotics_call`).
- Long robot logs are checked in segments (`verify_log_stream`,
  `verifyLogStream`, `VerifyLogStream`), within the policy's `robotics` limits:
  `robotics.maxInputBytes` and `robotics.maxItems`. The defaults are 64 MiB and
  1,000,000 items, up to 1 GiB and 50,000,000.
- Group checks among robots take signed credentials, and trust nobody without a
  trusted issuer set.
- A proof set can carry a third proof, `slhdsa128-jcs-2024` (SLH-DSA, FIPS 205),
  added with `vouch init --add-post-quantum-key --slh-dsa`.
  `credential.requireSuites` in the policy names the proofs a verifier requires.
  The composite proof stays refused, and the proof-set calls refuse anything
  that isn't a proof set.
- A verifier given no key source accepts a did:key issuer only once it's named.
  You name it with `trusted_root=[did]` (TypeScript `trustedRoot`, Go
  `WithTrustedRoot`), its key, or a policy that names it. `vouch verify` accepts
  your own saved identities and takes `--trust` or `--key`.
- Spend caps in every signing wrapper: `amount=` on the wrappers and
  `max_spend` on the grant.
- `signAiSdkTools` for the Vercel AI SDK.
- The Go `policy` package and `signer.Guard`.
- `Trust` on the .NET, JVM, Swift and C++ agents.
- The Gemini CLI extension also works as an Antigravity CLI plugin.
- The sidecar binary is checked against hashes pinned in the package.
- The short-link service treats every record the same.

## v4.2

- The specification is v1.7.
  - The delegation rules have no fixed depth limit.
  - did:webvh is in Section 6.1.3.
  - The MCP signer (24 tools) and the one Go sidecar are described in Sections
    10.4 to 10.6.
  - Section 10.7 covers the policy file and guard rules.
- The knowledge file holds every reference file of the Claude skill, which is
  the master copy.
- A credential travels in the `Vouch-Credential` header, and the guards read no
  request body.
- The heartbeat validator's missed-interval limit is
  `heartbeat.validator.maxMissed` in the policy file.

## v4.1

- The Python SDK, the TypeScript SDK and the Go sidecar run the protocol's rules
  on the same Rust core as every other SDK.
  - Python uses an extension built into the package (one ready-made wheel per
    platform; a source build or an editable install needs Rust).
  - TypeScript uses `@vouch-protocol-official/core-wasm`, which installs with the
    SDK (in a browser or edge runtime, call `initCore(bytes)` once).
  - Go uses cgo.
- New in TypeScript: `verifySessionVoucher`, `evaluateTrust` and `initCore`. The
  TypeScript guard checks session vouchers and authority state for the tiers
  that ask for them.
- With trusted roots named, TypeScript and Go refuse a credential from an issuer
  outside the roots that carries no delegation chain, as Python does. A host
  with its own chain rule turns this off with `chainRequiredOutsideRoots: false`
  in TypeScript or `signer.WithChainOutsideRoots()` in Go.
- Go's `signer.VerifyWithReason` gives the refusal reason in the same words as
  the other SDKs.

## v4.0

Release 4.0 is a simplification. The protocol is the same, with fewer ways to
do each thing.

- One guard engine, `Guard(policy).check(credential, call)`, behind MCP servers,
  plain functions, FastAPI, Hasura, A2A cards and OpenAI tool calls.
  `sign_tools` is the one signing verb.
- One policy file, `vouch-policy.json`, checked with `vouch policy check`. It
  names who may call, the credential limits and the rules.
- `VOUCH_KEY` is the one setting that names a signing key.
- One Go sidecar, which needs a policy file. `vouch media serve` serves media.
- `import vouch` gives 42 names. The rest sit under modules such as
  `vouch.heartbeat`, `vouch.profiles`, `vouch.servers` and `vouch.tools`.
  Extras such as `vouch-protocol[langchain]` replace the separate framework
  packages.
- Session lineage freezes a copied key.
- The MCP packages are `vouch-mcp-signer` and
  `@vouch-protocol-official/mcp-guard`.
- `network.allowedOrigins` takes `chrome-extension://` and `moz-extension://`
  origins.
- The old per-framework minting tools (`VouchSignerTool`, `sign_request`,
  `sign_action`, `sign_with_vouch`, `VertexAISigner`) are removed.
