# AI Assistants: Claude Skill, OpenAI GPT, Gemini Gem, Vouch Assistant

Vouch Protocol ships four AI surfaces that help developers integrate the protocol.
They share one canonical knowledge base, so answers are consistent
across them.

## Comparison at a glance

| Tool | Where it runs | Best for | Limitations |
|---|---|---|---|
| Claude Skill | Claude Code (CLI) | Hands-on integration: edits files, runs commands, audits your repo. | CLI-only today. |
| Vouch Assistant | Vouch website + mobile app | Quick Q&A in the browser; signs real Vouch credentials live. | No access to your local code. |
| OpenAI Custom GPT | ChatGPT (Plus / Team / Enterprise) | Familiar UI for ChatGPT users. Optional Actions integration calls the hosted assistant to sign. | Requires a paid ChatGPT plan. |
| Gemini Gem | Gemini (Free / Advanced / Workspace) | Google Workspace tools (Docs, Sheets, Gmail, Search). | No programmatic Actions. |

## Claude Skill

A drop-in skill for Claude Code that teaches Claude the Vouch Protocol SDK
shapes, DID conventions, cryptosuite identifiers, and integration
patterns. The skill is a directory of Markdown reference files;
Claude reads the matching file before answering Vouch Protocol questions.

### Install

**macOS / Linux**

```bash
mkdir -p ~/.claude/skills
cp -r ~/vouch-protocol/claude-skill ~/.claude/skills/vouch-protocol
```

**Windows (PowerShell)**

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.claude\skills"
Copy-Item -Recurse "$env:USERPROFILE\vouch-protocol\claude-skill" "$env:USERPROFILE\.claude\skills\vouch-protocol"
```

Restart Claude Code and run `/skills` to confirm. You should see
`vouch-protocol` listed.

### How it triggers

Phrases that load the skill: `vouch-protocol`, `did:web`, `eddsa-jcs-2022`,
`mldsa44-jcs-2024`, `BitstringStatusList`, `SessionVoucher`,
`Heartbeat Protocol`, and natural-language variants like "sign a credential
with Vouch Protocol" or "verify a Vouch Protocol credential".

### What's in the skill

Thirty-one reference files, one per topic: the SDKs (`python-sdk.md`,
`typescript-sdk.md`, `go-sidecar.md`, `language-sdks.md`), the core protocol
(`credential-format.md`, `delegation.md`, `revocation.md`, `post-quantum.md`,
`root-of-trust.md`, `did-webvh.md`, `threshold-signing.md`,
`cross-device-identity.md`, `transport.md`), the runtime pieces
(`state-verifiability.md`, `accountable-autonomy.md`, `budgets-limits-audit.md`,
`pacing-profile.md`, `outcome-evidence.md`, `reputation-evidence.md`,
`conformance.md`, `robotics.md`), and `overview.md`, `quickstart.md`,
`integrations.md`, `sidecar.md`, `sidecar-tiers.md`, `disconnected-edge.md`,
`troubleshooting.md`, plus `agent-trust-index.md`, `verified-contributor.md` and
`ai-assistants.md` (this file). Plus
`SKILL.md` (the manifest) and `README.md` (install steps).

### Updating

**macOS / Linux**

```bash
cd ~/.claude/skills/vouch-protocol
git pull
```

**Windows (PowerShell)**

```powershell
cd $env:USERPROFILE\.claude\skills\vouch-protocol
git pull
```

The skill versions with the protocol. Pull whenever Vouch Protocol releases
a new cryptosuite or SDK shape.

### Claude Desktop / web app

Skills are a Claude Code (CLI) feature. On the Desktop or web app,
paste the contents of `SKILL.md` and the relevant `reference/*.md`
files into your project's Custom Instructions or system prompt.

## OpenAI Custom GPT

We publish the GPT's configuration in the `openai-gpt/` directory of
the repo. You build your own GPT by pasting the instructions and
uploading the knowledge files. We do not host a shared GPT, so anyone
who needs one builds and owns their own.

### Build steps

1. Open https://chatgpt.com/gpts/editor and click Create.
2. Switch to the Configure tab.
3. Paste: Name (from `name.txt`), Description (from `description.txt`),
   Instructions (from `instructions.md`), Conversation starters (one
   per line from `conversation-starters.md`).
4. Upload all files in `openai-gpt/knowledge/` to the Knowledge section.
5. Capabilities: enable Web Browsing and Code Interpreter.
6. Optionally add Actions: paste `actions.yaml`, configure auth per
   `actions-auth.md`. This lets the GPT call the hosted Vouch Protocol
   Assistant's `/act` endpoint.
7. Save as Only me (private), Anyone with the link, or Public.

### Why publish the config instead of a shared GPT

Custom GPTs are tied to an OpenAI account, change owner with
acquisitions, and cannot be forked. Publishing the source-of-truth in
the repo lets each team build a version it controls, audits, and updates.

### Requires

ChatGPT Plus, Team, or Enterprise. The Vouch Protocol content also works as
plain instructions in a free ChatGPT session, you just lose the
Knowledge file feature.

## Gemini Gem

A Gem (Google's Custom GPT equivalent) configured for Vouch Protocol. It uses
Google Workspace tools when relevant: Docs, Sheets, Gmail, Calendar,
Search.

### Build steps

1. Open https://gemini.google.com/gems/create and click New Gem.
2. Paste: Name (from `gemini-gem/name.txt`), Description, Instructions
   (from `gemini-gem/instructions.md`).
3. Upload `gemini-gem/knowledge/vouch-knowledge.md`. It is one file that holds
   a section for every topic.
4. Add the prompts from `examples.md` as the Gem's Examples.
5. Preview, then Save & share (Private / Anyone with link / Workspace org).

### Tier compatibility

- Free tier: Gems work, with a smaller knowledge allowance. If the
  knowledge file is too large, keep the overview, quickstart, credential
  format and troubleshooting sections.
- Gemini Advanced / Google AI Pro: the full knowledge file.
- Workspace plans: the full knowledge file plus org-wide sharing through the
  admin console.

### What the Gem does that the GPT cannot

Native Google Workspace tools. The Gem can draft a Google Doc with a
quickstart, summarize a Sheet of credentials, or compose a Gmail draft,
within the Gemini surface. The GPT relies on Actions for any external
write.

The Gem confirms before any Workspace write. It will draft, show you
the draft, then ask before creating or sending.

## Gemini CLI and Antigravity CLI

The `gemini-extension/` folder installs in both Google terminal agents and connects them to `vouch-mcp-signer`, the Vouch Protocol MCP server. The signing key stays in the server's process, so the model only sees signed credentials.

```bash
pip install vouch-mcp-signer   # the MCP server
vouch init -y                  # an identity in ~/.vouch
vouch policy init              # ./vouch-policy.json: what this agent may sign
gemini extensions install https://github.com/vouch-protocol/vouch --path gemini-extension
```

For the Antigravity CLI, install the same folder as a plugin: `agy plugin install <path to gemini-extension>`, then `agy plugin enable vouch`. It brings an always-on rule and three skills: `vouch-sign`, `vouch-identity` and `vouch-session`. At install, both ask for `VOUCH_KEY` and `VOUCH_KEY_PASSPHRASE` (kept in the keychain), `VOUCH_DID`, `VOUCH_POLICY` and `VOUCH_DIR`.

## Vouch Assistant (the chat on the website)

The chat helper on vouch-protocol.org and the mobile app. Answers
questions about Vouch Protocol and signs real Vouch Protocol credentials when you ask
it to. It is open source under `website-agent/` in the repo.

### Built from

- LLM: Anthropic by default (configurable: OpenAI, Gemini)
- RAG: in-process TF-IDF index over the canonical docs
- Web framework: FastAPI streamed via Server-Sent Events
- Signing: the Vouch Protocol Python SDK behind a small dev sidecar
- Frontend: a React chat component mounted in the Next.js site
- Audit log: append-only JSONL of every signed credential

### What it can do

- Answer questions about the protocol, SDKs, and integrations from
  the canonical docs.
- Walk through verification errors step by step.
- Sign a real Vouch Protocol credential for a small allow-list of demo actions:
  answer_question, share_quickstart, generate_starter, open_github_issue,
  send_email. Each signed credential renders inline as a card with the
  issuer DID, intent, cryptosuite, and a Show raw JSON toggle.

### Its DID and A2A endpoint

The assistant's DID is `did:web:agent.vouch-protocol.com`. It resolves to
`https://agent.vouch-protocol.com/.well-known/did.json`, which the assistant
serves itself from the signing sidecar's key. To check a credential it signed,
call `vouch.verify(credential)`. The issuer key resolves from that DID.

Other agents can talk to it over A2A. `POST /a2a` takes a JSON-RPC 2.0
`message/send` request with text parts. It answers through the same retrieval
and model path as the chat, with the same 4000-character limit. The reply
carries its signed Vouch Protocol credential in `metadata.vouchCredential`. No actions
are reachable through this endpoint.

Its A2A agent card is at `/.well-known/agent-card.json`. The card is signed
with `vouch.integrations.a2a.sign_agent_card` when the sidecar starts, is valid
for 90 days, and lists `https://agent.vouch-protocol.com/a2a` as its URL.

### Privacy and safety

- The assistant only sees what you type in chat.
- It refuses to operate on pasted private keys, JWKs, or mnemonics, and
  advises you to rotate the corresponding key.
- The signing key never enters the LLM process. It lives in the sidecar.
  Even if a prompt-injection attack convinces the LLM to leak the key,
  there is no key in the LLM process to leak.
- The assistant only signs intents in a small allow-list, so the LLM
  cannot mint arbitrary credentials.

### Run it yourself locally

Three processes:
1. Sidecar: `python -m vouch_agent.dev_sidecar --did did:web:agent.example.com --port 8877`
2. Backend: `uvicorn vouch_agent.main:app --host 127.0.0.1 --port 8000`
3. Frontend: copy the React widget into your Next.js site, or use the
   standalone harness under `website-agent/standalone/` on port 3200.

Set `VOUCH_LLM_PROVIDER` to `anthropic`, `openai`, or `gemini`, and the
matching API key.

## Which one should I use?

- You're integrating Vouch Protocol into your code right now -> **Claude Skill**
- You want to try Vouch in your browser, fast -> **Vouch Assistant**
- Your team lives in ChatGPT -> **OpenAI Custom GPT**
- Your team lives in Google Workspace -> **Gemini Gem**

All four route to the same documentation, so answers are consistent.
Pick the one that fits your daily tool.
