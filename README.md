# Vouch Protocol™

<p align="center">
 <img src="docs/assets/vouch-wordmark.png" alt="Vouch Protocol" width="400">
</p>

<sub><em>Vouch Protocol™ is a common-law trademark.</em></sub>

<p align="center"><strong>Vouch Protocol: verifiable identity and signed permissions for AI agents, MCP tools and robots. See which agent did what, and who allowed it. An open standard with one core and SDKs for Python, TypeScript, Go, Rust, C++, .NET, Java and Swift.</strong></p>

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

## Swarms of agents: approve the job once

Every helper stays inside it. You write one job card, or check a draft made from your prompt, and read it in ten seconds: what your agent is free to do, what it may do only so many times, and what it must ask you about first. Your agent and every helper it makes share one set of limits. A guard in front of each tool checks each call to that tool against the card.

- One limit for the whole swarm, however many agents it creates.
- Hit a limit, and only that kind of action stops. The rest carries on.
- Every copy traces back to its owner.

```bash
vouch job "Fix the login bug and email Asha when done" --tools tools.json -- python agent.py
```

[How it works](https://vouch-protocol.org/concepts/swarms/), [the guide](https://vouch-protocol.org/help/#job-cards) and [a demo in your browser](https://vouch-protocol.org/demos/job-card/).

**Long sessions.** Heartbeats keep trust live while the agent works. The job card keeps it inside the job. An agent that works all night stays trusted all night, and you can stop it in the middle. [How it works](https://vouch-protocol.org/concepts/long-sessions/).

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

### 5-minute quickstart, in Python and TypeScript

In 5 minutes you go from nothing to a working result. You make an identity, sign a credential, and check it. Then you give a helper a job card from one prompt, and watch a guard refuse a call the card does not allow.

Everything runs on your own computer. You need no domain and no server. It needs Vouch Protocol 5.0.0 or newer (the TypeScript SDK 6.0.0 or newer).

#### Step 1: install

```bash
pip install vouch-protocol                # Python, and the vouch command
npm i @vouch-protocol-official/sdk        # TypeScript
```

The `vouch` command comes with the Python package. For TypeScript, install both: pip gives you `vouch init`, npm gives you the SDK.

#### Step 2: make your identity

```bash
vouch init
```

It prints your new DID, the name others know you by. Yours is different:

```
🔑 NEW AGENT IDENTITY GENERATED

DID: did:key:z6MknVDoE9wyyV6CmQg9RKSHP8fCzRgEVNyGeLp8EkJ1iShQ
```

Your identity holds two keys. One is Ed25519, the signature in wide use today. The other is ML-DSA, which is built to hold up against quantum computers. Your computer's own vault keeps the lock (the macOS Keychain, Windows, or the keyring or TPM on Linux), so there is nothing to type.

No vault on this computer, such as a server or a container? Then `vouch init` asks you for a passphrase to lock the key with, even with `--yes`. In a script, with no terminal, it stops and prints the command to run. To try things out with no lock, run `vouch init --no-passphrase`. It saves the identity in a file only you can read.

#### Step 3: sign a credential

A credential is a signed note that says what your agent did. It now carries both signatures by default.

```python
from vouch import AgentIdentity

me = AgentIdentity.load()  # the identity `vouch init` saved
credential = me.sign(action="read", target="crm", resource="customers/7")
print("Signatures:", ", ".join(proof["cryptosuite"] for proof in credential["proof"]))
```

```
Signatures: eddsa-jcs-2022, mldsa44-jcs-2024
```

#### Step 4: check it

```python
ok, passport = me.verify(credential)
print("Valid:", ok, "| signed by me:", passport.issuer == me.did)
```

```
Valid: True | signed by me: True
```

#### Step 5: give a helper a job card from one prompt

A job card is a permission for one job. You write one prompt, and Vouch Protocol drafts the card. You read it and say yes once. It uses plain word rules, no AI model.

```python
from vouch.job import MemoryJobStore

helper = AgentIdentity(persist=False)  # a helper agent, kept in memory
tools = [
    {"name": "look_up_customer", "arguments": ["customer_id"]},
    {"name": "delete_customer", "arguments": ["customer_id"]},
]
store = MemoryJobStore()  # the card's count, kept in memory


def say_yes(screen, body):
    print(screen)
    return True  # in your app, ask the person here


card = me.job_card(
    "Look up 3 customers",
    to=helper,
    tools=tools,
    target="crm",
    store=store,
    approve=say_yes,
)
```

You see the card. The prompt asked for 3 lookups, so the helper gets 3. It never asked for a delete, so a delete waits for your yes:

```
JOB CARD    ends in 1 hour
"Look up 3 customers"

For:        this agent (did:key:z6Mk...uSW)
Shared by:  this agent and every helper it creates

LIMITED
  look up customer     look_up_customer 3 different customers

ASK ME FIRST
  delete customer      delete_customer

Everything else is refused.
Counted at: this computer
Fence: off. Your agent's own code could reach anything you can.
That includes the counts on this computer: the limits hold for an agent that plays fair, and only the fence makes them hold for one that does not.
Your key is not locked. An agent that reads it can sign as you.
```

"This agent" is the helper, and its DID ends differently in yours. The last line shows because this run used `vouch init --no-passphrase`.

You also see a note on stderr: `AgentIdentity minted identity did:key:... (did:key, in memory only, not persisted)`. It is about the helper. A helper is made for one run and never saved, so this note is expected.

#### Step 6: watch a call outside the card get refused

A guard stands in front of your tools and checks every call. It trusts cards you sign, so it pins both of your keys.

```python
from vouch import Guard
from vouch.policy import Rules

rules = Rules(target="crm", roots=[me.did]).trust_key(me)
for tool in tools:
    rules = rules.allow(tool["name"], resource="job:*/*")
guard = Guard(rules, job_store=store, audit=False)


def ask(action, **arguments):
    request = helper.sign_call(action, parent_credential=card, **arguments)
    decision = guard.check_call(request)
    return "ALLOWED" if decision.allowed else "REFUSED: " + (decision.help or decision.reason)


for number in range(1, 5):
    print(f"Look up customer {number}:", ask("look_up_customer", customer_id=f"C{number}"))
print("Delete customer 1:", ask("delete_customer", customer_id="C1"))
```

```
Look up customer 1: ALLOWED
Look up customer 2: ALLOWED
Look up customer 3: ALLOWED
Look up customer 4: REFUSED: This kind of action has used up its number on the job card, for the agent and all its helpers. The rest of the work can go on, and the owner can allow one more with vouch job approve.
Delete customer 1: REFUSED: The job card says this action needs the owner's yes first. Wait for the owner to approve the request, then sign the call again.
```

Three lookups go through. The 4th is over the card's limit, and the delete needs your yes, so the guard refuses both. The guard also writes one line per call to its log (stderr), such as `DENY ... job limit reached`.

All of it is in one file: [examples/quickstart_5min.py](examples/quickstart_5min.py). Run `vouch init` once, then `python examples/quickstart_5min.py`.

#### The same in TypeScript

Run `vouch init` first, as in step 2. Then save this as `quickstart.mjs` and run `node quickstart.mjs`:

```js
import { AgentIdentity, Guard, MemoryJobStore, policyFromObject } from '@vouch-protocol-official/sdk';

// Steps 3 and 4: sign with two signatures, then check
const me = await AgentIdentity.load(); // the identity `vouch init` saved
const credential = await me.sign({ action: 'read', target: 'crm', resource: 'customers/7' });
console.log('Signatures:', credential.proof.map((proof) => proof.cryptosuite).join(', '));
const result = await me.verify(credential);
console.log('Valid:', result.valid, '| signed by me:', result.passport?.issuer === me.did);

// Step 5: one prompt becomes a job card for a helper
const helper = await AgentIdentity.create(undefined, { persist: false });
const tools = [
  { name: 'look_up_customer', arguments: ['customer_id'] },
  { name: 'delete_customer', arguments: ['customer_id'] },
];
const store = new MemoryJobStore();
const card = await me.jobCard('Look up 3 customers', {
  to: helper,
  tools,
  target: 'crm',
  store,
  approve: (screen) => {
    console.log(screen);
    return true; // in your app, ask the person here
  },
});

// Step 6: a guard that trusts cards you sign, with both of your keys pinned
const myKeys = { ed25519: await me.signer.getPublicKeyMultikey(), mldsa: me.signer.publicKeyMLDSAMultikey() };
const policy = policyFromObject({
  version: 1,
  target: 'crm',
  trust: { roots: [me.did], keys: { [me.did]: myKeys } },
  rules: [{ did: '*', allow: tools.map((tool) => ({ action: tool.name, resource: 'job:*/*' })) }],
});
const guard = new Guard(policy, { jobStore: store, audit: false });

async function ask(action, args) {
  const request = await helper.signCall(action, args, { parentCredential: card });
  const decision = await guard.checkCall(request);
  return decision.allowed ? 'ALLOWED' : `REFUSED: ${decision.help ?? decision.reason}`;
}
for (let n = 1; n <= 4; n++) {
  console.log(`Look up customer ${n}:`, await ask('look_up_customer', { customer_id: `C${n}` }));
}
console.log('Delete customer 1:', await ask('delete_customer', { customer_id: 'C1' }));
```

It prints the same lines as the Python steps, with `Valid: true | signed by me: true` in lower case.

If `vouch init` kept the lock in your computer's vault, TypeScript opens it through the `vouch-sidecar` program. When that program is missing, `AgentIdentity.load()` says so, and the first `npx vouch-sidecar-ts` run downloads it.

#### What you just did

- Made one identity with two keys.
- Signed a credential with both signatures, and checked it.
- Turned one prompt into a job card, and said yes once.
- Saw the guard let 3 lookups through, and refuse the 4th and the delete.

Next: write the card's limits yourself (`vouch job --limits card.yaml`), or put a guard in front of a real MCP server with [the first lesson](docs/lessons/first-protected-mcp-server.md).

New to this? [The first lesson](docs/lessons/first-protected-mcp-server.md) builds a protected MCP server (one with customer tools) in about ten minutes: install, make an identity, write the rules with one command, then see an unsigned call refused, a signed read allowed and a signed delete refused. It also runs as [a notebook in Colab](https://colab.research.google.com/github/vouch-protocol/vouch/blob/main/docs/lessons/first-protected-mcp-server.ipynb). With Vouch Protocol 5.0.0 or newer, [a second notebook](examples/notebooks/01-first-guarded-server.ipynb) covers the same steps with shorter calls.

---

## What Vouch Protocol is

> **The Open Standard for AI Agent Identity & Accountability**
>
> When Anthropic launched MCP, they solved "how agents call tools."
> They didn't solve "how we TRUST those agents."
>
> **Vouch Protocol is the SSL certificate for AI agents.**

Vouch Protocol is not one tool, it is a set of them. Here is the whole map.

### On the command line
- **`vouch init`** makes an agent identity (a DID, an Ed25519 key and a post-quantum key). On its own it makes a did:key, which needs nothing hosted. `--domain` makes a did:web, whose DID document `vouch did-document` prints. `vouch whoami` prints the saved DID.
- **`vouch sign` / `vouch verify`** sign a payload and verify it.
- **`vouch policy init --root yourcompany.com`** writes a `vouch-policy.json` for grants from your company: any agent holding one may call, within its grant. With no domain, the company sends you the file that `vouch whoami --keys > owner.txt` writes, and you give that: `--root owner.txt` ([how](#4-guard-a-service-with-a-policy)). **`vouch delegate`** writes such a grant, **`vouch trust`** adds another company, and **`vouch policy check`** tells you every problem in the file.
- **`vouch sidecar`** runs the signing sidecar, which holds your agent's key so the model never has it. See [the sidecar](#the-signing-sidecar).
- **`vouch vitals`** runs a heartbeat vitals service: agents send a signed heartbeat at every interval and get back a short-lived live pass.
- **`vouch git`** signs every git commit cryptographically, set up in one command, with a verified badge for your README.
- **`vouch run`** starts an agent inside a file-access fence on Linux: `vouch run -- python agent.py`. The kernel lets it reach its workspace and the paths you list, and keeps your keys out of its reach. See [Fenced runs](docs/fenced-run.md).
- **`vouch scan`** finds leaked key material in your code before it ships (a private key in a file, a seed in an env var, a DID document that accidentally carries a private key).
- **`vouch attribute`** separates who wrote which line. When an AI assistant and a human both edit a file, this records the AI's lines under the AI's own key and your lines under yours, so when a line causes an incident you can prove which of you wrote it. See [the Claude Code integration](vouch/integrations/claude_code/README.md).
- **`vouch trifecta`** warns when one agent can read private data, read text from strangers and send data out, all at once. Try `vouch trifecta --scopes read_email,browse_web`.
- **`vouch grade`** grades how a domain publishes its agent identity: `vouch grade agent.example.com`.
- **`vouch audit export`** checks an audit trail, then writes it out for BigQuery.
- **`vouch git verify`** checks the signatures on your recent commits.
- **`vouch bind`** says which workspace (a SPIFFE ID) your agent runs in, for a server that checks it. See [docs/spiffe-bridge.md](docs/spiffe-bridge.md).
- **`vouch media`** signs images (with C2PA support) and runs the media server (`vouch media serve`).
- **`vouch history`** shows everything your machine keeps about one agent (audit trail, flight recorder, grants, vitals service records) in one timeline, with every record checked. An edited record is marked FAILED, never hidden. See [docs/agent-history.md](docs/agent-history.md).

### For your agents
- **One guard for every receiving side.** `vouch.guard.Guard` decides whether a call may run, and the MCP, FastAPI, Hasura, A2A, OpenAI and plain-function adapters are thin layers over it. It reads one [policy file](#one-policy-file).
- **MCP signer (`vouch-mcp-signer`)** a Model Context Protocol server so any MCP client (Claude Desktop, Cursor, any agent) can create an identity, sign and verify credentials, scan for leaked keys and decode DIDs, out of the box.
- **Signing sidecar** keeps signing keys out of the model's context, so a prompt injection cannot read them.
- **Continuous trust** heartbeats and live passes, so trust is a live signal that has to be renewed, not a badge that is issued once and trusted forever.
- **Authority freshness** a signed authority state with a counter that only goes up, so a state change (a fraud signal, a suspended mandate) collapses the acceptable freshness window to now for a high-consequence action, even when time-decay trust still passes. See [docs/authority-freshness.md](docs/authority-freshness.md).
- **SPIFFE bridge** ties an agent to the SPIFFE ID of the workload it runs as, so a guard refuses a credential that arrives from any other workload. The guard checks it in all eight languages. See [docs/spiffe-bridge.md](docs/spiffe-bridge.md). In Python, install `vouch-protocol[spiffe]`.
- **Spending limits and payments.** A signed budget says how much an agent may spend per payment, per day and per payee. The same check reads a payment request shaped like AP2 or x402. See [examples/budget_payment_demo.py](examples/budget_payment_demo.py) and [the guide](https://vouch-protocol.org/help/#budgets).
- **Root of trust.** Trust one root, let it name issuers, and check any agent by a short chain back to it. [Guide](https://vouch-protocol.org/help/#root-of-trust).
- **Caveats.** Add a live condition to a grant. It stays on every smaller grant made from it. [Guide](https://vouch-protocol.org/help/#accountable-autonomy-overview).
- **Keep part of it out.** A rule's `except` closes some files or addresses that the rest of the rule allows. [Guide](https://vouch-protocol.org/help/#policy-except).
- **End every grant at once.** Raise the grant epoch, and every grant made before it stops. [Guide](https://vouch-protocol.org/help/#grant-epochs).
- **Outcome evidence.** An agent says what it expects before it acts, and signs what happened after. That builds a track record others can check. [Guide](https://vouch-protocol.org/help/#outcome-evidence).
- **AAT tokens.** The MCP signer can check a tool call, arguments included, against an AAT delegation chain. See [the MCP signer](packages/vouch-mcp-signer/README.md).
- **OpenTelemetry traces** put sign, verify and guard decisions into your own traces, with a fixed reason for each refusal and no call arguments or keys on any span. See [docs/observability/opentelemetry.md](docs/observability/opentelemetry.md).

### Framework integrations
Each framework has an extra of the same name on the one package. Each one issues a credential for a tool call, with optional delegation back to a human principal.
- **`vouch-protocol[langchain]`** signs each LangChain tool call, sync or async, before the tool runs.
- **`vouch-protocol[langgraph]`** signs LangGraph tool calls and graph nodes, so a signed trail runs across the whole graph.
- **`vouch-protocol[crewai]`** a CrewAI tool, with supervisor-to-worker delegation that can only narrow authority, never widen it.
- **`vouch-protocol[a2a]`** binds an A2A (Agent2Agent) Agent Card to an identity, so two agents can verify each other before they collaborate. It is an A2A extension: see [the guide](docs/interop/a2a-extension-v1.md).
- **`vouch-protocol[openai]`** signs OpenAI function calls and checks them on the other side.
- **`vouch-protocol[agent-framework]`**, **`[pydantic-ai]`**, **`[strands]`**, **`[llama-index]`** and **`[claude-agent-sdk]`** sign every tool call in Microsoft Agent Framework, Pydantic AI, AWS Strands Agents, LlamaIndex and the Claude Agent SDK. They don't run a tool unsigned on their own: a call that cannot be signed answers the model with the reason. See [docs/integrations/agent-frameworks.md](docs/integrations/agent-frameworks.md).
- **Vercel AI SDK** and **Mastra** (TypeScript): `signAiSdkTools` and `signMastraTools` sign each tool before it runs.
- Every wrapper takes `amount=` (TypeScript `amount`), so a grant can cap what an agent spends.
- **`vouch-protocol[goose]`** registers the MCP signer as an extension for Block's Goose agent, so a Goose session can sign and verify out of the box.
- **`vouch-protocol[mlflow]`** signs an MLflow model artifact at registration time, bound to a content digest so any change to the weights breaks the signature.
- **`vouch-protocol[safetensors]`** embeds a credential in a `.safetensors` header, complementary to OpenSSF Model Signing, so a model carries who produced it.

### SDKs, in the language you use
Python, TypeScript, and Go are the full reference implementations. A Rust core with idiomatic Swift, JVM (Java and Kotlin), .NET, and C wrappers shares one codebase, so every language produces byte-identical output, verified against shared test vectors. A WebAssembly build is included for the browser and the edge. Python, TypeScript and Go run the protocol's rules on that same core: Python through an extension built into the package, TypeScript through WebAssembly and Go through cgo.

| Language | Where | What it is |
|---|---|---|
| Python | `pip install vouch-protocol` | The reference implementation, the command line, the guards, the servers |
| TypeScript | `@vouch-protocol-official/sdk` | The SDK, the guard engine, robotics, and the sidecar launcher |
| Go | `go-sidecar/` | The signing sidecar, the signer and robotics packages |
| Rust | `core/vouch-core` | The canonical crypto and decision code the bindings share |
| Swift, JVM, .NET, C++, WebAssembly | `sdks/`, `core/wasm` | Wrappers over the Rust core |

The same thing has the same name in every SDK, such as `trusted_root` in Python, `trustedRoot` in TypeScript and `WithTrustedRoot` in Go. The [list of names](https://vouch-protocol.org/help/#shared-names) gives each one per language, and says which signatures each signing call makes.

### Robots and embodied agents
A robot is an agent with a body, so identity and accountability matter even more once it can cause physical harm. See [Robots](#robots-across-languages) below.
- **Gemini Robotics.** Check every tool call from Gemini Robotics-ER 2 against the robot's signed grant before it moves, in all eight SDKs. See [docs/integrations/gemini-robotics.md](docs/integrations/gemini-robotics.md).

### Inside your AI tools
- **VS Code extension** (`vscode-vouch/`): pastes a working starter in Python, TypeScript or Go. Build it from source.
- **Claude Skill**, **OpenAI Custom GPT**, and **Gemini Gem** packages that teach your AI assistant how to add Vouch Protocol to your code, running on your own AI subscription.
- **Gemini CLI and Antigravity CLI**: `gemini-extension/` connects either one to the MCP signer, so the agent signs its actions with the key kept out of the model.

### Media and the web
- **C2PA Content Credentials** for images, with trust anchors you choose. See [C2PA](#c2pa-content-credentials).
- **Vouch Sonic** an audio watermark that carries provenance through sound.
- **Browser extension** for Chrome and Edge that signs text you select and checks signed text on web pages, with a key kept in the browser.

### For your repositories
- **Gatekeeper GitHub App** verifies commit signatures on every pull request and blocks leaked keys before they merge.
- **Leaked-key GitHub Action**: add `uses: vouch-protocol/vouch/actions/vouch-scan@main` to a workflow, and a pull request with a leaked key fails. See [actions/vouch-scan](actions/vouch-scan/README.md).
- **Conformance action**: add `uses: vouch-protocol/vouch/conformance-action@main` to test an implementation in CI and get a level from L1 to L3. See [conformance-action](conformance-action/README.md).
- **Amnesia**: sign each allow or block decision of [Amnesia](https://github.com/vouch-protocol/amnesia) as a record anyone can check. See [docs/integrations/amnesia.md](docs/integrations/amnesia.md).

### For the ecosystem
- **Agent Trust Index** an open benchmark that scans agents in the wild and measures how many can actually prove who they are. (Spoiler: today, almost none.)

[Read the spec →](https://github.com/vouch-protocol/vouch/blob/main/docs/vouch_guide.md) | [Join Discord →](https://discord.gg/mMqx5cG9Y)

---

## The Problem

AI agents are making real-world API calls with **ZERO cryptographic proof** of:
- **WHO** they are
- **WHAT** they intended to do
- **WHEN** they did it

**Examples of the risk:**
- Healthcare AI accesses patient data → HIPAA violation risk
- Financial AI makes unauthorized trades → Liability nightmare
- Customer service AI leaks data → Compliance failure

**Current solutions:**
- **DIY JWT signing** → No agent-specific features, security mistakes easy
- **Nothing** → Most people just YOLO it and hope for the best

---

## The Solution

**Vouch Protocol** provides cryptographic identity for AI agents, modeled after SSL/TLS:

- **Verifiable Credentials** (VC Data Model 2.0)
- **Data Integrity proofs** (`eddsa-jcs-2022` cryptosuite, no JOSE/JWS dependency)
- **Decentralized Identifiers** (`did:web`, `did:webvh`, `did:key`)
- **Multikey verification methods** (algorithm-agnostic, post-quantum ready)
- **Post-quantum by default** (two proofs on every tool call and grant an agent signs: `eddsa-jcs-2022` + `mldsa44-jcs-2024`, with `slhdsa128-jcs-2024` as an optional third)
- **Human-readable JSON** (proof attaches as a sibling object, no Base64-wrapped opaque payload)
- **Framework-agnostic** (works with MCP, LangChain, CrewAI, AutoGPT, AutoGen, Vertex AI)
- **Cross-language interop** (Python, TypeScript, Go, byte-identical canonical form)
- **Open source** (Apache 2.0 license, with a public portfolio of defensive prior-art disclosures)

**Think of it as:**
- SSL certificate = Proves website identity
- **Vouch Protocol = Proves AI agent identity**

---

## How It Works

### The Workflow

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

**4 Simple Steps:**
1. **Generate Identity**: `vouch init` makes an Ed25519 keypair and a DID. A did:key needs nothing hosted. For a did:web, publish a DID Document listing the key (`#key-1` for Ed25519, plus `#key-2` as a Multikey for ML-DSA-44 when you add the post-quantum key).
2. **Sign Action**: The agent (or its sidecar) issues a Verifiable Credential carrying `action`, `target`, and `resource`, secured by an `eddsa-jcs-2022` Data Integrity proof.
3. **Send to API**: Send the credential in the `Vouch-Credential` request header (or in the `_meta` of an MCP call).
4. **Guard**: The API resolves the issuer's DID, validates the proof, checks the time window, that the credential names exactly this call, that the issuer is trusted and that the policy's rules allow it, and marks the credential used so it cannot be replayed.

### The Trust Model

```mermaid
flowchart TB
  subgraph IDENTITY["Identity Layer"]
    DID["DID<br/>did:web / did:webvh / did:key"]
    MK["Multikey<br/>algorithm-agnostic key encoding"]
  end
  subgraph FORMAT["Credential Layer"]
    VC["Verifiable Credential<br/>(VC Data Model 2.0)"]
    INTENT["Intent payload<br/>action · target · resource"]
  end
  subgraph CRYPTO["Cryptographic Proof"]
    JCS["JCS canonicalization (RFC 8785)"]
    DEFAULT["eddsa-jcs-2022<br/>(Ed25519, default)"]
    PQ["mldsa44-jcs-2024<br/>(ML-DSA-44, second proof, on by default)"]
  end
  IDENTITY --> FORMAT
  FORMAT --> CRYPTO
  JCS --> DEFAULT
  JCS --> PQ
```

**Trust = Verifiable Credentials + Data Integrity + Decentralized Identifiers + Multikey, with a post-quantum proof set by default.** The same math that secures SSL/TLS, plus the standardized primitives that secure verifiable credentials elsewhere on the web, applied to AI agents.

---

## Why Vouch Protocol?

### vs. DIY JWT

| Feature | Vouch Protocol | DIY JWT |
|---------|---------------|---------|
| **Agent-specific** | ✅ (designed for agents) | ❌ (generic) |
| **MCP integration** | ✅ (native) | ❌ (manual) |
| **Framework integrations** | ✅ (LangChain, CrewAI, etc.) | ❌ |
| **Audit trail format** | ✅ (VC standardized) | ❌ (custom) |
| **standards-aligned** | ✅ (`eddsa-jcs-2022` Data Integrity) | ❌ |
| **Multikey verification methods** | ✅ (algorithm-agnostic) | ❌ |
| **Post-quantum signatures** | ✅ (`mldsa44-jcs-2024` proof set) | ❌ |
| **Cross-implementation interop tests** | ✅ (Python, TypeScript, Go) | ❌ |
| **Security best practices** | ✅ (built-in) | ⚠️ (easy to mess up) |

---

## Install

One package, with an extra for each thing you want on top:

```bash
pip install vouch-protocol                       # the core: identity, signing, verifying, guards, heartbeats
pip install "vouch-protocol[mcp,fastapi]"        # more than one extra at once
pip install "vouch-protocol[all]"                # every extra except openvla and dev
```

The package carries the Rust core as a built-in extension. There is one ready-made wheel per platform, covering Python 3.9 and later, so pip needs no compiler. On a platform without a ready-made wheel, pip builds from source, which needs a Rust toolchain (https://rustup.rs), and so does an editable install from a checkout.

`import vouch` loads in a few milliseconds and pulls in only the names most programs need. Everything else is at its full module path (`vouch.heartbeat.canary`, `vouch.profiles.robotics`), and loads when you import it.

| Extra | Adds |
|---|---|
| `mcp`, `fastapi`, `hasura` | The guard for MCP servers, FastAPI and Starlette routes, and the Hasura auth webhook |
| `mcp-signer` | The MCP signer server (`vouch mcp-signer`, `vouch-mcp-signer`) |
| `vitals` | The heartbeat vitals service (`vouch vitals`) |
| `sidecar` | The Python launcher and client for the Go sidecar (no extra packages) |
| `media`, `media-server` | C2PA and native image signing, and the media server (`vouch media serve`) |
| `robotics`, `pacing`, `budgets`, `reputation`, `reasoning`, `transport` | The opt-in profiles under `vouch.profiles` |
| `langchain`, `langgraph`, `crewai`, `autogen`, `openai`, `agent-framework`, `pydantic-ai`, `strands`, `llama-index`, `claude-agent-sdk`, `a2a`, `goose`, `adk`, `vertex`, `n8n`, `mlflow`, `safetensors`, `streamlit` | The framework signers under `vouch.integrations` |
| `yaml`, `redis`, `metrics`, `tracing`, `spiffe`, `aws`, `gcp` | YAML policy files, a shared replay store, Prometheus and OpenTelemetry, the SPIFFE bridge, and cloud keys |

A guard or server that needs an extra you have not installed stops with the exact `pip install "vouch-protocol[<extra>]"` line.

### Raspberry Pi

There are ready-made wheels for both kinds of Raspberry Pi OS, so a Pi needs no compiler:

- **64-bit Raspberry Pi OS** (Pi 3, 4, 5 or Zero 2 W): pip picks the Linux aarch64 wheel.
- **32-bit Raspberry Pi OS** (Pi 2, 3, 4, 5 or Zero 2 W): pip picks the Linux armv7 wheel. Raspberry Pi OS already points pip at piwheels, which has 32-bit builds of the packages Vouch Protocol depends on.

Raspberry Pi OS wants Python packages in a virtual environment. Upgrade pip inside it first, so it knows the newest wheel names:

```bash
python3 -m venv ~/vouch-env
~/vouch-env/bin/pip install --upgrade pip
~/vouch-env/bin/pip install vouch-protocol
```

The original Pi Zero, Pi Zero W and Pi 1 use an older ARMv6 chip and have no ready-made wheel. The Raspberry Pi Pico is a microcontroller and does not run Python packages from PyPI. Neither is covered.

---

## Sign, verify and guard

### 1. Make an identity

```bash
vouch init -y          # makes a did:key: nothing to host
vouch whoami           # prints its DID
```

The identity is saved in `~/.vouch/keys`, and the commands below find it there. For an identity on your own domain, run `vouch init --domain agent.example.org`, then host the file that `vouch did-document --out did.json` writes at `https://agent.example.org/.well-known/did.json`.

`vouch init` also writes the identity as a key file in `~/.vouch/keyfiles` and prints its path, so `VOUCH_KEY=<that file>` signs as the same identity on another machine or in a container (an identity locked with a passphrase gets no key file). Older key files convert once with `vouch keys convert <file> --out <new file>`.

On a server, name the key with `VOUCH_KEY` instead: a key file, `kms:aws:<key>` or `kms:gcp:<key version>`, the key itself, or `ephemeral` for a throwaway key while you try things out. `VOUCH_DID` picks the identity when more than one is saved, and `VOUCH_KEY_PASSPHRASE` unlocks a key file saved with a passphrase.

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

Your identity has two public keys. A did:key name holds only the first one (Ed25519), so whoever checks you also needs the second (ML-DSA). `vouch whoami --mldsa-key` prints it. A did:web identity lists both in its web document, so nobody has to pass them around.

Or make an identity right in your code. `AgentIdentity` holds a key and signs with it.
```python
from vouch import AgentIdentity

me = AgentIdentity(persist=False)   # a throwaway did:key, kept in memory
credential = me.sign(action="read", target="reports-api", resource="reports/q3")
print(credential["issuer"] == me.did)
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

A call that cannot be signed does not run. It stops with `SigningRefusedError`, and the message says what to fix, such as "run `vouch init`" when no identity is saved.

### 3. Check it (service side)

From the command line, your own credential:
```bash
vouch verify credential.json
```

Another agent's did:key credential needs both of its public keys. The agent makes a small keys file with `vouch whoami --keys > agent.txt` and sends it to you. Then:
```bash
vouch verify credential.json --trust agent.txt
```

From Python:

```python
import vouch
from vouch import AgentIdentity

agent = AgentIdentity(persist=False)   # stands in for the other agent
credential = agent.sign(action="read", target="reports-api", resource="reports/q3")

# What you need from them: their DID and their two public keys
ed25519 = agent.did.removeprefix("did:key:")
mldsa = agent.signer.public_key_mldsa()

is_valid, passport = vouch.verify(credential, public_key=ed25519, mldsa_public_key=mldsa)
print(is_valid, passport.intent)
```

```
True {'action': 'read', 'target': 'reports-api', 'resource': 'reports/q3'}
```

A did:web issuer needs neither argument: both keys are read from its DID document.

A verifier accepts each credential once, so that a copied credential cannot be replayed. Verifying the same credential a second time in a demo returns `(False, None)`. To check it again while you experiment, add `replay_store=False` to the call. The `vouch verify` command checks one credential and does not remember it from one run to the next, so it accepts the same credential again. `vouch.verify` remembers each credential it accepted for as long as the process runs, and a guard can share its memory across processes and replicas (`VOUCH_REPLAY_STORE`).

### 4. Guard a service with a policy

A service that acts on credentials reads one file, `vouch-policy.json`: who may call, how long a credential may live, and what each caller may do.

```bash
vouch policy init --root yourcompany.com --target payments
vouch policy check
```

The first line writes a policy for grants from your company: any agent holding one may call, and may do what its grant allows. `--target` is the name callers sign for (an MCP server uses its own name, so it needs none). The second line prints every problem in a policy, each with its place in the file.

Is your company's identity a did:key? Its name holds one of its two public keys, so give the command the file that `vouch whoami --keys > owner.txt` writes on the company's machine: `--root owner.txt`. A did:web identity lists both keys in its web document, so its domain is enough.

Then your company gives each agent a grant. The agent writes down who it is, its name and its public keys, and sends you the file:

```bash
vouch whoami --keys > agent.txt
```

On the machine that holds the company's identity, give the grant to that file. The grant then names the agent's keys, so your service needs nothing new for this agent:

```bash
vouch delegate --to agent.txt --action pay --target payments --resource invoice --valid-for 30d --out grant.json
```

So you pin the company's keys and no others. Say Acme has fifty agents, and each one signs with both of its keys. Your server is told Acme's two keys, once. It checks both signatures of all fifty, and of the next agent Acme adds.

This needs 5.1.0 or later, on the server and where the grant is made. On 5.0.0, `vouch whoami --mldsa-key` prints a did:key's second key, and this command adds it to the policy, once for the company and once for each agent: `vouch trust --mldsa-key AGENT_DID=KEY`.

An agent whose tools say what they act on (`resource="invoice/{invoice_id}"`) needs no change. Start it with the grant, and every call it signs is signed under it:

```bash
VOUCH_GRANT=grant.json python3 agent.py
```

A call the grant does not cover is refused and does not run.

To cap what one call may spend, add `--max-spend 100` to the grant. Then a tool also says which of its arguments is the amount (`amount="amount"`), and a call that spends more is refused.

You can also give the grant in code, and state what a call spends:


```python
import json
import vouch

grant = json.load(open("grant.json"))
credential = vouch.sign_intent("pay", target="payments", resource="invoice/42", amount=50, parent_credential=grant)
```

It can hand a helper agent a smaller grant by itself. This writes the file the helper signs under:

```bash
vouch delegate --to HELPER_DID --action pay --target payments --resource invoice/42 --parent grant.json --out helper.json
```

Is the server a protected MCP server (such as one for your files or GitHub), and is your AI assistant Codex or Claude Code? Then one command does the signing. It prints the line that adds the server to your AI assistant:

```bash
VOUCH_GRANT=grant.json vouch connect https://tools.example.org/mcp
```

Changed your mind? Stop an agent from its next call on. Run this in the folder of the server's policy:

```bash
vouch revoke AGENT_DID
```

Name a grant file in place of the DID to stop only that grant.

Stop an agent from code (new in 5.0.0). The guard on your server does the same, and writes the same list:

```python
guard.revoke("did:key:z6Mk...")    # stop this agent
guard.unrevoke("did:key:z6Mk...")  # let it in again
```

You can also write the policy by hand. This one lets a single agent pay invoices. Put in the agent's DID (`vouch whoami`), the text after `did:key:` as `ed25519`, and its `vouch whoami --mldsa-key` as `mldsa`:

```json
{
  "version": 1,
  "target": "payments",
  "trust": {
    "issuers": ["did:key:z6Mk..."],
    "keys": { "did:key:z6Mk...": { "ed25519": "z6Mk...", "mldsa": "u..." } }
  },
  "rules": [
    {
      "did": "did:key:z6Mk...",
      "allow": [{ "action": "pay", "resource": "invoice/*" }]
    }
  ]
}
```

Or write the same rules in Python, with no JSON. They are checked exactly as the file is, and `Rules()` on its own allows nothing:

(`Rules` is new in 5.0.0; on 4.4.1 write the rules in a policy file.)

```python
from vouch.policy import Rules

agent_did = "did:key:z6Mk..."       # the agent's `vouch whoami`
agent_mldsa = "u..."                # the agent's `vouch whoami --mldsa-key`

rules = (
    Rules(target="payments", issuers=[agent_did])
    .trust_key(agent_did, agent_did.removeprefix("did:key:"), agent_mldsa)
    .allow("pay", resource="invoice/*")
)
```

Pass `rules` wherever a policy goes: `Guard(rules)`, `FastMCP("payments", policy=rules)`, or `vouch.verify(credential, policy=rules)`. `vouch.verify` then checks the credential against those rules too.

Then one guard decides every call, and a thin adapter puts it in front of your framework. Each credential must name exactly this call (its action, this service as the target, and the call's resource), come from a trusted issuer, live no longer than the policy allows, and be unused. It is marked used only after every other check passes.

```python
from vouch.guard import Guard, Refused, require

guard = Guard()      # ./vouch-policy.json, or the file VOUCH_POLICY names

@require(guard, resource="{invoice}", amount="amount")   # what a call acts on and spends
def pay(invoice: str, amount: int) -> str:
  return f"paid {amount} for {invoice}"

pay("invoice/42", 50, credential=credential_for_this_call)   # runs
```

A refusal raises `Refused`, whose `.decision` says why (`credential already used`, `no matching rule`, `untrusted issuer`, and so on), and the function body never runs.

Every receiving side has the same shape:

```python
# FastAPI and Starlette routes (pip install "vouch-protocol[fastapi]")
from typing import Annotated, Any
from fastapi import Depends, FastAPI
from vouch.guard.fastapi import RouteGuard

app = FastAPI()
route_guard = RouteGuard()           # reads vouch-policy.json, or takes a guard

@app.get("/reports")
async def reports(passport: Annotated[Any, Depends(route_guard(action="read"))]):
  return {"agent": passport.sub}
# The credential comes in the Vouch-Credential header. Its resource is the request:
# what vouch.guard.http_resource returns for it (the method and the URL, and for a
# method with a body, a hash of the body), so the agent signs that same string.
# Too large for a header? In a JSON body it goes in {"vouchProtocol": {"credential": ...}}.
```

```python
# MCP servers (pip install "vouch-protocol[mcp]"): every tool is guarded by default
from vouch.guard.mcp import FastMCP

mcp = FastMCP("payments")            # reads vouch-policy.json, or takes policy= or guard=

@mcp.tool(resource="invoice/{number}")      # a grant for "invoice" covers it
def pay_invoice(number: str) -> str:
  return "paid " + number
# The server shows that template to every client, so an agent knows what to sign.
# The credential travels in the call's _meta. A client that cannot set _meta passes it in
# the tool's `credential` argument instead, as the credential's JSON in a string.
# For a tool that spends, amount="amount" holds a grant's spending cap to what it really spends.
# Already have a server? vouch.guard.mcp.guard_server(server, resource={"pay_invoice":
# "invoice/{number}"}) guards its tool calls.
```

On the calling side, one line signs a call and sends it. `call` reads what the server says to sign for the tool, signs exactly that with a new credential, and sends it. If the server doesn't say clearly, nothing is sent:

(`call` is new in 5.0.0.)

```python
result = await agent_id.call(session, "pay_invoice", number="42", target="payments")
# agent_id is your vouch.AgentIdentity; session is your MCP ClientSession (on mcp 2.x, a Client).
# With a grant, leave out target=: the grant's target is used.
```

```python
# The Hasura auth webhook (pip install "vouch-protocol[hasura]")
from vouch.guard.hasura import HasuraWebhook

webhook = HasuraWebhook(guard, resource="https://hasura.example.com/v1/graphql")
allowed, session_variables = webhook.authenticate({"Vouch-Credential": credential_json})
```

```python
# OpenAI tool calls
from vouch.guard.openai import check_tool_call

decision = check_tool_call(guard, tool_call, credential)
if not decision.allowed:
  print(decision.reason)
```

```python
# A2A Agent Cards
from vouch.guard.a2a import check_agent_card

decision = check_agent_card(guard, signed_card)
```

A card can hold its credential in an A2A extension, and an A2A message can carry a signed call. [The guide](docs/interop/a2a-extension-v1.md) has an example you can run.

For TypeScript, the same engine ships in the SDK (`Guard`, `checkRequest`, `requireGuard`), and `@vouch-protocol-official/mcp-guard` is the thin adapter for MCP servers.

Every other feature, with one short Python example each, is in [Vouch Protocol from Python](docs/guides/sdk-python.md).

### 5. Keep trust live with a heartbeat vitals service

A vitals service takes a signed heartbeat from an agent at every interval and answers with a short-lived live pass. It reads the `heartbeat.vitalsService` section of its policy: `agents` lists the agents it accepts, and `requireAudience` (on by default) means a heartbeat must name this vitals service. Put your agent's DID from `vouch whoami` in `vitals-policy.json`:

```json
{
  "version": 1,
  "heartbeat": {
    "vitalsService": {
      "agents": ["did:key:z6Mk..."],
      "requireAudience": true
    }
  }
}
```

```bash
pip install "vouch-protocol[vitals]"
vouch vitals --dev --did did:web:localhost --policy vitals-policy.json   # a local trial on 127.0.0.1:8088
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
  audience="did:web:localhost",               # the vitals service's DID: GET /healthz names it
)
beat = session.build_request()
answer = httpx.post("http://127.0.0.1:8088/heartbeat", json=beat.to_dict())
print(answer.status_code, answer.json()["ok"])  # 200 True, with a signed live pass
```

`vouch.heartbeat.scheduler.HeartbeatScheduler` sends one at every interval, resends when a send fails, and starts a new session by itself after a lapse.

---

## One policy file

`vouch-policy.json` is the one place a guard, the MCP signer, the vitals service and the sidecar read their settings. Each section is optional, and each component checks that the sections it needs are there.

| Section | What it holds |
|---|---|
| `target` | The service name a credential must carry |
| `trust` | Who may call: `issuers`, pinned `keys`, delegation `roots`, `acceptDelegates` |
| `credential` | How long a credential may live (`maxLifetime`, 1 hour by default), its size, clock skew, post-quantum requirement, the suites a credential must carry (`requireSuites`) |
| `checks` | Revocation, delegation chains, and whether a resource is required |
| `rules` | What each caller (a DID, or `"*"`) may do: action, target and resource patterns, with an optional consequence tier |
| `freshness` | How live trust must be per tier: a live pass, a trust threshold, authority freshness |
| `network` | The replay store, the hosts and origins a server answers, and DID resolution |
| `heartbeat` | The vitals services a guard trusts, and the vitals service's own settings |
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
| `VOUCH_VITALS_HOST`, `VOUCH_VITALS_PORT`, `VOUCH_VITALS_REVOKE_TOKEN`, `VOUCH_VITALS_DATA_DIR` | The vitals service's address, its `/revoke` credential and its data folder |
| `VOUCH_MEDIA_HOST`, `VOUCH_MEDIA_PORT`, `VOUCH_MEDIA_TOKEN` | The media server's address and token |

`vouch trust <did or domain>` adds a delegation starting point to the policy in use and prints its path: the file `VOUCH_POLICY` names, then `./vouch-policy.json`, then your personal policy in `$VOUCH_DIR/policy.json`, which only the command-line tools and the MCP signer read. A guard or library verifier never reads anything it was not handed.

---

## Heartbeats and session chains

A credential says who an agent was when it signed. A heartbeat says it is still there. The agent sends a small signed heartbeat at every interval. A vitals service checks its signature, its place in the sequence and a chain of commit-and-reveal canary values, and answers with a short-lived live pass. Trust decays with time and is renewed only by a live, in-order agent.

```python
import base64
import json
from datetime import datetime, timezone

import vouch
from vouch.autosign import resolve_signer
from vouch.credential import sign_live_pass
from vouch.crypto import multikey
from vouch.heartbeat.lineage import AgentLineageStore
from vouch.heartbeat.session import HeartbeatSession
from vouch.heartbeat.trust import compute_trust_at
from vouch.heartbeat.vitals import HeartbeatVitals

agent = resolve_signer()

# A vitals service is an identity of its own. For a local trial, make a throwaway did:key.
keys = vouch.generate_identity()
raw = base64.urlsafe_b64decode(json.loads(keys.public_key_jwk)["x"] + "==")
vitals_signer = vouch.Signer(
  private_key=keys.private_key_jwk,
  did="did:key:" + multikey.encode_ed25519_public(raw),
  mldsa_keypair=keys.mldsa_keypair(),
)
# agent_keys: the vitals service checks both of the agent's signatures.
vitals = HeartbeatVitals(
  vitals_did=vitals_signer.did, agent_keys=[agent], interval_seconds=60, max_missed_intervals=2
)

# The agent keeps its session chain on disk, so a restart continues where it left off.
session = HeartbeatSession(
  subject_did=agent.did, signer=agent, lineage_store=AgentLineageStore(agent.did)
)

now = datetime.now(timezone.utc)
session.record_action(b"read:calendar")              # what the agent did since the last beat
beat = session.build_request(now=now)
result = vitals.validate(beat.to_dict())
live_pass = sign_live_pass(result.live_pass, vitals_signer)
print(result.ok, round(compute_trust_at(live_pass, now), 2))
```

In production the agent sends `beat.to_dict()` to a vitals service over HTTPS (`HeartbeatScheduler` calls your send function at every interval, resends a lost heartbeat and keeps the latest live pass), and the vitals service is `vouch vitals --policy vouch-policy.json` (`pip install "vouch-protocol[vitals]"`). It reads what it accepts from `heartbeat.vitalsService` in the policy. For a local trial, set `"heartbeat": {"vitalsService": {"acceptAnyDidKey": true}}` and run `vouch vitals --policy vouch-policy.json --dev --did did:web:localhost`. A guard names the vitals services it trusts in the same file. Once it names one, every consequence tier asks for a live pass. A tier that should take calls with no live pass says so, and the guard says at start-up which tiers those are:

```json
{
  "heartbeat": { "vitals": ["did:web:vitals.example.com"] },
  "freshness": { "tiers": { "routine": { "requireSession": false }, "sensitive": { "trustThreshold": 0.8 } } }
}
```

Each new session names the one it follows, so a vitals service holds a chain per agent. Two sessions that follow the same session prove that a key was copied, and the vitals service freezes that key and shows a proof anyone can check. `vouch init` starts the chain at `genesis` when it makes an identity, `AgentLineageStore` keeps it on disk, and `session.start_new_session()` continues it. Running copies of one agent use replica identities, so each has its own chain under one grant.

---

## The signing sidecar

The sidecar is one Go program. It holds the agent's key and signs what the agent is about to do, so a prompt-injected model has no key to leak. The agent asks it over HTTP on localhost, and the sidecar signs only what the policy's `rules` allow for its own DID.

```bash
vouch policy init --signer --action transfer   # this machine's own DID may sign transfer
vouch sidecar                                  # listens on 127.0.0.1:8877
```

`vouch sidecar` finds the Go binary and starts it with the flags you gave. When there is none, it downloads the ready-made binary for your platform from the sidecar's GitHub release, checks it against the SHA-256 this package pins for that release and the release's `SHA256SUMS`, keeps it in `~/.vouch/bin` and runs it (`VOUCH_SIDECAR_NO_DOWNLOAD=1` turns the download off). The TypeScript SDK ships a launcher that does the same (`vouch-sidecar-ts`). Other ways to get the binary:

```bash
# a sidecar-v* release: vouch-sidecar-<os>-<arch> and SHA256SUMS, from
#   https://github.com/vouch-protocol/vouch/releases
docker run ghcr.io/vouch-protocol/sidecar:latest        # the container image
cd go-sidecar && bash build-native.sh && go build ./cmd/vouch-sidecar   # from source: Rust, Go and a C compiler
```

The sidecar will not start without a policy file. The policy's `signing` section sets the validity window, the post-quantum proof and consent, and its `network` section sets the browser origins and host names it answers. `--key` (or `VOUCH_KEY`) picks the key (a key file, `kms:aws:<key>`, `kms:gcp:<key version>`, or `ephemeral`), and `VOUCH_SIDECAR_TOKEN` is the bearer token callers send.

From Python:

```python
import vouch
from vouch.servers.sidecar import SidecarClient

sidecar = SidecarClient()      # http://127.0.0.1:8877
credential = sidecar.sign({"action": "transfer", "target": "payments", "resource": "invoice/42"})

keys = sidecar.public_keys()   # the sidecar's two public keys
ok, _ = vouch.verify(
    credential,
    public_key=keys["publicKeyMultibase"],
    mldsa_public_key=keys["mldsa"]["publicKeyMultibase"],
    replay_store=False,
)
print(ok)                      # True
```

The client talks to the sidecar itself: it uses no proxy and follows no redirect. Over plain http it sends the token only to a nearby sidecar: one on this machine, at a private address such as 172.18.0.2, or named by one word with no dot, such as `vouch-sidecar` in Docker Compose. Give a sidecar anywhere else an https address.

An agent that holds a grant from a person or another agent passes it as `parent_credential`. The sidecar builds the delegation links itself and refuses anything outside the grant.

---

## Robots across languages

A robot is an agent with a body. The robotics profile ships capabilities on the same `eddsa-jcs-2022` credentials as the rest of Vouch Protocol: hardware-rooted identity, model and config provenance, physical capability scopes, robot-to-robot trust handshakes, a black box and kill switch, perception provenance, and more, with disconnected-edge support for robots that cannot reach the network. A robot credential signed in any language verifies in every other, pinned by the shared vectors in `test-vectors/robotics/`.

| Language | Where |
|---|---|
| Python | `vouch.profiles.robotics` (`pip install "vouch-protocol[robotics]"`) |
| TypeScript | `packages/sdk-ts/src/robotics` |
| Go | `go-sidecar/robotics` |
| Rust, and through it Swift, JVM, .NET, C++, WebAssembly | `core/vouch-core` (`robotics`), wrapped in `sdks/` and `core/wasm` |

```python
from vouch.autosign import resolve_signer
from vouch.profiles.robotics import PhysicalAction, build_physical_scope_credential, check_physical_action

operator = resolve_signer()

credential = build_physical_scope_credential(
  operator,
  subject_did="did:web:robot-7.example.com",
  max_force_n=100,
  max_speed_mps=2.0,
  max_speed_near_humans_mps=0.5,
  allowed_zones=["zone-A"],
  shift_windows=[{"start": "08:00", "end": "18:00"}],
)
scope = credential["credentialSubject"]["physicalScope"]

near_a_person = PhysicalAction(force_n=50, speed_mps=1.5, near_humans=True, zone="zone-A", time_hm="10:00")
print(check_physical_action(scope, near_a_person).reasons)   # ['near_humans speed_exceeded: 1.5 m/s > 0.5 m/s']
```

A robotics verifier trusts a did:key issuer only when you tell it which key or issuer to trust: pass the key, name the issuer in the verifier's trusted set, or pin the subject of a self-attestation. A handshake trust policy that names a domain trusts that domain only; name the path to trust a DID under it. See [docs/robotics.md](docs/robotics.md).

On ROS 2 (Jazzy and Humble), the [`vouch_ros2` action gate](integrations/ros2/README.md) sits between the planner and the actuators. It lets an action through only when a planner the robot trusts signed it, or a planner holding an operator's grant, and when it fits the robot's limits, and it records every decision in the black box.

---

## C2PA Content Credentials

`vouch media sign --c2pa` signs an image with a C2PA manifest that also carries the signer's Vouch Protocol identity. Verification trusts only the certificate authorities you give it:

```bash
pip install "vouch-protocol[media]"

# Sign with a throwaway test certificate (development only) and keep its CA
vouch media sign photo.jpg --c2pa --save-test-ca test-ca.pem -o photo_signed.jpg -n "Demo Signer"

vouch media verify photo_signed.jpg --c2pa                                    # refused: the certificate chains to no trusted CA
# trusted: also give the signer's second public key, which a did:key name does not hold
vouch media verify photo_signed.jpg --c2pa --trust-anchors test-ca.pem \
  --mldsa-key "$(vouch whoami)=$(vouch whoami --mldsa-key)"
```

In Python:

```python
from vouch import AgentIdentity
from vouch.profiles.media.c2pa import MediaVerifier

me = AgentIdentity.load()   # the signer, who is you in this example
verifier = MediaVerifier(
    trust_anchors=open("test-ca.pem").read(),
    mldsa_keys={me.did: me.signer.public_key_mldsa()},
)
result = verifier.verify_image("photo_signed.jpg")
print(result.is_valid, result.signer_identity.display_name)
```

Nothing is trusted by default. To check manifests from real cameras and editing tools, pass the PEM file of the C2PA trust list as `trust_anchors`. The DID in the manifest counts as the signer only when a credential issued by that DID ties it to this file. A file whose manifest is stored somewhere else is refused, and nothing is fetched. For production signing, use a certificate from a CA on the C2PA trust list and run the media server (`vouch media serve`, `pip install "vouch-protocol[media-server]"`). See [examples/c2pa](examples/c2pa/README.md).

---

## Integrations

Works with all major AI frameworks out-of-the-box:

- **Model Context Protocol (MCP)**: a signer for Claude Desktop and Cursor, and a guard for MCP servers
- **LangChain**: sign tool calls automatically
- **Microsoft Agent Framework, Pydantic AI, AWS Strands, LlamaIndex, Claude Agent SDK**: every tool call signed, and a call that cannot be signed does not run
- **Mastra and the Vercel AI SDK** (TypeScript): signed tools
- **CrewAI**: multi-agent identity management
- **AutoGPT**: autonomous agent signing
- **AutoGen**: Microsoft multi-agent framework
- **Google Vertex AI**: sign function calls
- **Google ADK**: native ADK tool integration
- **n8n**: low-code agent workflows

[See all integrations →](https://github.com/vouch-protocol/vouch/tree/main/vouch/integrations)

---

## Enterprise Features

- **Key Rotation**: automatic rotating keys for production
- **Voice AI Signing**: sign audio frames in real-time
- **Cloud keys**: Ed25519 keys in AWS KMS and Google Cloud KMS sign credentials, and the private key never leaves the service (`VOUCH_KEY=kms:aws:<key>` or `kms:gcp:<key version>`, for the sidecar and the Python signer). Azure Key Vault does not offer Ed25519 keys
- **Heartbeat vitals service**: `vouch vitals` runs a heartbeat vitals service that renews agent sessions, with a container image and a Kubernetes manifest
- **Reputation Scoring**: track agent behavior over time
- **Revocation Registry**: revoke a single credential with a status list, or a whole DID with the registry
- **Redis Caching**: production-scale verification, and one replay store shared by every replica (`VOUCH_REPLAY_STORE=redis://...`)
- **Post-quantum by default**: every tool call an agent signs and every grant it gives carries an `eddsa-jcs-2022` proof and an `mldsa44-jcs-2024` proof, in line with NIST CNSA 2.0 / NSM-10 migration timelines. An SLH-DSA proof (`slhdsa128-jcs-2024`, FIPS 205) can join the set, ML-DSA-65 is an option, and a verifier can name the suites it requires with `credential.requireSuites` in its policy file

### Post-Quantum Example

Both signatures are on by default, and there is nothing extra to install.

```python
import vouch
from vouch import Signer, generate_identity

keys = generate_identity("agent.example.com")
signer = Signer.from_keypair(keys)   # carries both keys
credential = signer.sign(
  action='submit_clinical_finding',
  target='trial:NCT00000001',
  resource='https://fda-submissions.example.com/api/findings',
)
# The credential's `proof` is an array of independent Data Integrity proofs
# over the same document: eddsa-jcs-2022 and mldsa44-jcs-2024.
# Every one has to validate.

# A verifier needs both public keys. A did:web DID lists them in its DID
# document (`vouch did-document`). For a local check, pass them:
ok, passport = vouch.verify(
  credential,
  public_key=keys.public_key_jwk,
  mldsa_public_key=signer.public_key_mldsa(),
)
```

For Ed25519 alone, sign with `post_quantum=False`, and have the verifier pass `require_post_quantum=False`.

---

## What changed in 4.0

Release 4.0 is a simplification. The same protocol, with fewer ways to do each thing:

- One guard engine (`vouch.guard.Guard`) behind every receiving side, instead of one per framework.
- One policy file (`vouch-policy.json`) instead of a pile of environment variables and rule files.
- One signing sidecar (the Go program), and one key variable (`VOUCH_KEY`).
- One package with extras. `import vouch` gives 45 names, and everything else is at its full module path.

The [CHANGELOG](CHANGELOG.md) has the full list and an "Upgrading to 4.0" guide that maps every removed name to its replacement.

---

## Use cases

- **Financial services.** A signed, accountable record of every trade or transfer an agent makes.
- **Healthcare.** An auditable trail for every access to patient data.
- **Customer service.** Proof of which agent touched which customer record, and on whose authority.
- **Agent to agent.** When one organization's agent calls another's, each can verify the other before acting.

[See full examples →](https://github.com/vouch-protocol/vouch/tree/main/examples)

---

## Documentation

- [Quick Start](https://github.com/vouch-protocol/vouch#quick-start)
- [Vouch Protocol Specification (v1.7 normative)](https://vouch-protocol.com/specs/SPEC/)
- [Post-Quantum Implementation Guide](https://github.com/vouch-protocol/vouch/blob/main/docs/hybrid-pq-implementation-guide.md)
- [Protocol Specification (developer guide)](https://github.com/vouch-protocol/vouch/blob/main/docs/vouch_guide.md)
- [Integration Guides](https://github.com/vouch-protocol/vouch/tree/main/vouch/integrations)
- Help pages: [job cards](https://vouch-protocol.org/help/#job-cards), [copies of one agent](https://vouch-protocol.org/help/#replica-identities), [signing and sending an MCP call](https://vouch-protocol.org/help/#mcp-call)
- [Threat Model and Security Considerations](https://github.com/vouch-protocol/vouch/blob/main/docs/THREAT_MODEL.md)
- [Defensive Prior Art Disclosures (more than 130 PADs)](https://github.com/vouch-protocol/vouch/tree/main/docs/disclosures)
- [FAQ and Discussions](https://github.com/vouch-protocol/vouch/discussions)
- Other languages: Python quickstart in [Hindi](docs/translations/hi/quickstart.md)

---

## Community

- **Discord** - Ask questions, share use cases → [Join now](https://discord.gg/mMqx5cG9Y)
- **GitHub Discussions** - Technical discussions → [Start a discussion](https://github.com/vouch-protocol/vouch/discussions)
- **Twitter/X** - Updates and announcements → [@Vouch_Protocol](https://x.com/Vouch_Protocol)

---

## Roadmap

### Built (release 5.0.0)

- [x] **Verifiable Credentials + Data Integrity** (`eddsa-jcs-2022` cryptosuite)
- [x] **Multikey verification methods** (algorithm-agnostic, multibase + multicodec)
- [x] **Post-quantum profile** (`eddsa-jcs-2022` + `mldsa44-jcs-2024` proof set, NIST CNSA 2.0 / NSM-10 aligned)
- [x] **SDKs in eight languages** (Python, TypeScript, Go, Rust, C++, .NET, Java, Swift) with the same canonical form via RFC 8785 JCS, checked against shared test vectors
- [x] **Rust core** shared by the SDKs, with a WebAssembly build
- [x] **TPM key locking** on Linux
- [x] **Specification drafted** and submitted to the open standards group for incubation
- [x] **More than 130 Prior Art Disclosures** (defensive publications)
- [x] Identity Sidecar architecture (LLM-isolated keys)
- [x] Heartbeat Protocol with adaptive Trust Entropy
- [x] Resource-bound delegation chains with capability narrowing
- [x] MCP integration (Claude Desktop, Cursor)
- [x] Framework adapters (LangChain, CrewAI, AutoGPT, AutoGen, Vertex AI, Google ADK, n8n)
- [x] C2PA Content Credentials integration
- [x] Audio watermarking (Vouch Sonic, sub-band steganography)
- [x] DID-linked voice biometric enrollment
- [x] Browser extension (Chrome / Edge content signing)
- [x] GitHub App and Cloudflare Workers verification gateway

### Next

- [ ] Independent third-party cryptographic security audit (Trail of Bits / NCC Group / Cure53)
- [ ] Specification stabilization and external review
- [ ] Algorithm Quorum verification (M-of-N cryptosuite diversity, per PAD-046)
- [ ] Verifiable Delay Function rate-limiting for high-stakes agent actions (per PAD-047)
- [ ] Cryptographic Weight Binding for model-intrinsic AI identity (per PAD-043)
- [ ] Ephemeral ZK-State Channels for high-frequency agent-to-agent negotiation (per PAD-044)
- [ ] Retrieval-anchored proof of non-hallucination (per PAD-045)
- [ ] Standardized agent ledger metadata schema (per PAD-042)
- [ ] Edge-first WASM + ONNX client-side processing
- [ ] Signing with YubiKey and Secure Enclave keys

[View full roadmap and issue tracker →](https://github.com/vouch-protocol/vouch/issues)

---

## License

**Apache License 2.0**: See [LICENSE](https://github.com/vouch-protocol/vouch/blob/main/LICENSE)

You can use this freely in commercial and open-source projects.

The defensive prior-art disclosures in `docs/disclosures` are published to keep these methods free from patent capture. They are dedicated to the public domain under **CC0 1.0 Universal**, so anyone may copy, quote and build on them without asking.

*The Vouch Protocol specification is being developed as a open standard submission via the open standards group. The implementation is also being proposed to the Linux Foundation's AI & Data Foundation.*

---

## Acknowledgments

Inspired by:
- **SSL/TLS** (the gold standard for identity)
- **OAuth 2.0** (federated identity done right)
- **Verifiable Credentials** (the future of digital identity)

Built by [Ramprasad Gaddam](https://www.linkedin.com/in/rampy) ([Twitter/X](https://x.com/rampyg))

---

## Contributing

Contributions welcome. See [CONTRIBUTING.md](https://github.com/vouch-protocol/vouch/blob/main/CONTRIBUTING.md). Looking for a place to start? Browse our [good first issues](https://github.com/vouch-protocol/vouch/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22), and open a ready-made dev environment with one click using the [Open in GitHub Codespaces](https://codespaces.new/vouch-protocol/vouch) badge above.

**Areas where help is most useful:**
- [ ] Additional framework integrations (Haystack, Semantic Kernel, others)
- [ ] Cross-implementation interop test vectors (additional edge cases for JCS, VC, post-quantum proof sets)
- [ ] Tutorials and worked examples for regulated-sector deployments
- [ ] Independent security review and audit
- [ ] Wrappers for more languages (Ruby, PHP, Dart, others)

## Contributors

Everyone whose contribution is merged gets a signed Verified Contributor certificate and a place on [vouch-protocol.org/contributors](https://vouch-protocol.org/contributors/). GitHub lists them on this page too, under Contributors.

---

**Star this repo if you find it useful.**

[Star on GitHub](https://github.com/vouch-protocol/vouch) | [Join Discord](https://discord.gg/mMqx5cG9Y) | [Follow on X](https://x.com/Vouch_Protocol)

---

## Prior Art Disclosures

To ensure ecosystem freedom, we publish **more than 130 defensive prior art disclosures** covering novel methods across cryptographic identity, media provenance, voice biometrics, AI safety, post-quantum cryptography, AI coding assistant governance, and content authenticity. The first 55 are listed below. The full list is in [docs/disclosures](docs/disclosures/README.md):

| ID | Title | Category |
|----|-------|----------|
| [PAD-001](docs/disclosures/PAD-001-cryptographic-agent-identity.md) | Cryptographic Agent Identity | Identity |
| [PAD-002](docs/disclosures/PAD-002-chain-of-custody.md) | Chain of Custody Delegation | Identity |
| [PAD-003](docs/disclosures/PAD-003-identity-sidecar.md) | Identity Sidecar Pattern | Architecture |
| [PAD-004](docs/disclosures/PAD-004-smart-scan-verification.md) | DOM-Traversing Signature Matching | Verification |
| [PAD-005](docs/disclosures/PAD-005-reverse-lookup-registry.md) | Detached Signature Recovery | Verification |
| [PAD-006](docs/disclosures/PAD-006-trust-graph-url-chaining.md) | URL-Based Credential Chaining | Trust |
| [PAD-007](docs/disclosures/PAD-007-ghost-signature-telemetry.md) | Automated Provenance via Input Telemetry | Provenance |
| [PAD-008](docs/disclosures/PAD-008-hybrid-ssh-verification.md) | Hybrid Identity Bootstrapping | Identity |
| [PAD-009](docs/disclosures/PAD-009-localhost-identity-bridge.md) | Unified Local Identity via Localhost Bridge | Architecture |
| [PAD-010](docs/disclosures/PAD-010-semantic-consent-signing.md) | Context-Adaptive Semantic Consent | Privacy |
| [PAD-011](docs/disclosures/PAD-011-hierarchical-discovery-protocol.md) | Hierarchical Discovery Protocol | Discovery |
| [PAD-012](docs/disclosures/PAD-012-vouch-covenant.md) | Executable Usage Covenants in Media Manifests | Media / Rights |
| [PAD-013](docs/disclosures/PAD-013-vouch-airgap.md) | Air-Gapped Identity via Psychoacoustic Steganography | Audio |
| [PAD-014](docs/disclosures/PAD-014-vouch-sonic.md) | Robust Acoustic Provenance via Steganography | Audio |
| [PAD-015](docs/disclosures/PAD-015-ambient-witness-protocol.md) | Ambient Witness Protocol (BLE Crowdsourcing) | IoT / Provenance |
| [PAD-016](docs/disclosures/PAD-016-dynamic-credential-renewal.md) | Dynamic Credential Renewal ("Heartbeat Protocol") | Identity |
| [PAD-017](docs/disclosures/PAD-017-cryptographic-proof-of-reasoning.md) | Cryptographic Proof of Reasoning | AI Safety |
| [PAD-018](docs/disclosures/PAD-018-model-lineage-provenance.md) | Model Lineage Provenance ("Birth Certificate Protocol") | AI Safety |
| [PAD-019](docs/disclosures/PAD-019-glass-channel-protocol.md) | Transparent Agent Communication | AI Safety |
| [PAD-020](docs/disclosures/PAD-020-ratchet-lock-protocol.md) | Capability Acquisition Containment | AI Safety |
| [PAD-021](docs/disclosures/PAD-021-inverse-capability-protocol.md) | Graduated Autonomy via Inverse Capability Scaling | AI Safety |
| [PAD-022](docs/disclosures/PAD-022-swarm-limits-protocol.md) | Agent Population Governance | AI Safety |
| [PAD-023](docs/disclosures/PAD-023-content-policy-watermarking.md) | Machine-Readable Content Usage Policies in Audio Watermarks | Audio / Rights |
| [PAD-024](docs/disclosures/PAD-024-temporal-video-fingerprinting.md) | Temporal Perceptual Hashing for Video Provenance | Video |
| [PAD-025](docs/disclosures/PAD-025-edge-first-content-provenance.md) | Edge-First Content Provenance via Client-Side WASM | Architecture |
| [PAD-026](docs/disclosures/PAD-026-did-linked-voiceprint-enrollment.md) | DID-Linked Voice Biometric Enrollment | Voice / Biometrics |
| [PAD-027](docs/disclosures/PAD-027-shamir-split-biometric-recovery.md) | Shamir Secret Sharing of Biometric Enrollment Data | Recovery / Biometrics |
| [PAD-028](docs/disclosures/PAD-028-cross-modal-identity-provenance.md) | Unified Cross-Modal Identity-Bound Provenance | Multi-Modal / Identity |
| [PAD-029](docs/disclosures/PAD-029-eldear-scam-protection-identity.md) | Identity-Verified Communication Shield | Elder Safety / Voice |
| [PAD-030](docs/disclosures/PAD-030-zk-reputation-portability.md) | Zero-Knowledge Reputation Portability | Privacy / Trust |
| [PAD-031](docs/disclosures/PAD-031-canary-provenance-honeypots.md) | Adversarial Provenance Honeypots | Adversarial Detection |
| [PAD-032](docs/disclosures/PAD-032-cryptographic-mortality-protocol.md) | Cryptographic Mortality Protocol | Identity Lifecycle |
| [PAD-033](docs/disclosures/PAD-033-zk-pq-signature-compression.md) | ZK Proof Compression for Post-Quantum Signatures | Post-Quantum / ZKP |
| [PAD-034](docs/disclosures/PAD-034-composite-threshold-swarm-consensus.md) | Composite Threshold Aggregation for Swarm Consensus | Post-Quantum / Swarm |
| [PAD-035](docs/disclosures/PAD-035-async-chunked-edge-pq-signatures.md) | Asynchronous Chunked Verification and Edge PQ Signatures | Post-Quantum / Edge |
| [PAD-036](docs/disclosures/PAD-036-aggregated-reputation-scoring.md) | Aggregated Reputation Scoring via Verifiable State Receipts | Trust / Enterprise |
| [PAD-037](docs/disclosures/PAD-037-credential-federation.md) | Cross-Protocol Agent Credential Federation | Identity / Enterprise |
| [PAD-038](docs/disclosures/PAD-038-agent-capability-discovery.md) | Decentralized Agent Capability Discovery | Discovery / Multi-Agent |
| [PAD-039](docs/disclosures/PAD-039-jcs-deterministic-multi-party-trust-state.md) | Cross-Implementation Deterministic Multi-Party Trust State via JCS | Cross-Impl Determinism |
| [PAD-040](docs/disclosures/PAD-040-hybrid-composite-signature-same-canonical-bytes.md) | Hybrid Composite Signature Bound to Same Canonical Bytes (Ed25519 + ML-DSA-44) | Post-Quantum / Hybrid |
| [PAD-041](docs/disclosures/PAD-041-multikey-algorithm-agnostic-verification.md) | Algorithm-Agnostic Verification Method Resolution via Multikey Multicodec | Verification / Multikey |
| [PAD-042](docs/disclosures/PAD-042-standardized-metadata-schema-agent-ledger.md) | Standardized Metadata Schema for AI Agent Ledger Signatures | Metadata / Audit |
| [PAD-043](docs/disclosures/PAD-043-cryptographic-weight-binding.md) | Cryptographic Weight Binding for Model-Intrinsic AI Identity | AI Identity / Model |
| [PAD-044](docs/disclosures/PAD-044-ephemeral-zk-state-channels.md) | Ephemeral ZK-State Channels for Agentic Layer 2 Scalability | Scalability / ZK |
| [PAD-045](docs/disclosures/PAD-045-proof-of-non-hallucination-retrieval-anchoring.md) | Proof of Non-Hallucination via Cryptographic Retrieval Anchoring | AI Safety / RAG |
| [PAD-046](docs/disclosures/PAD-046-algorithm-quorum-cryptosuite-diversity.md) | Algorithm Quorum Verification via M-of-N Cryptosuite Diversity | Defense in Depth |
| [PAD-047](docs/disclosures/PAD-047-vdf-rate-limited-agent-actions.md) | Verifiable Delay Functions for Cryptographic Rate-Limiting | Agent Containment |
| [PAD-048](docs/disclosures/PAD-048-write-only-async-context-ledger.md) | Write-Only Async Context Ledger for LLM Coding Assistants | AI Coding / IP Protection |
| [PAD-049](docs/disclosures/PAD-049-decoupled-semantic-policy-extraction.md) | Decoupled Semantic Policy Extraction via Passive Source Monitoring | AI Coding / IP Protection |
| [PAD-050](docs/disclosures/PAD-050-zero-context-deterministic-egress-interception.md) | Zero-Context Deterministic Egress Interception | AI Coding / Egress Control |
| [PAD-051](docs/disclosures/PAD-051-parallel-intent-extraction-shadow-models.md) | Parallel Intent Extraction via Local Shadow Models | AI Coding / Local-First |
| [PAD-052](docs/disclosures/PAD-052-ui-state-sniffing-closed-box-ai-tools.md) | UI State Sniffing for Closed-Box AI Coding Tools | AI Coding / Compatibility |
| [PAD-053](docs/disclosures/PAD-053-time-bounded-ephemeral-rules.md) | Time-Bounded Ephemeral Rules with Auto-Expiry | AI Coding / Lifetime |
| [PAD-054](docs/disclosures/PAD-054-filesystem-hierarchy-policy-inheritance.md) | Filesystem-Hierarchy Policy Inheritance for AI Coding Workspaces | AI Coding / Composition |
| [PAD-055](docs/disclosures/PAD-055-cross-session-policy-re-anchoring.md) | Cross-Session Policy Re-Anchoring via Pre-Flight Context Replay | AI Coding / Continuity |

[View all disclosures →](docs/disclosures/README.md)
