# AI Assistants: Claude Skill, OpenAI GPT, Gemini Gem, Vouch Protocol AI Assistant

Vouch Protocol has four AI assistants that help developers add the protocol
to their code. Pick the one that lives where you already work.

All four read the same knowledge base, so they give the same answers.

## Comparison at a glance

| Tool | Where it runs | Best for | Limitations |
|---|---|---|---|
| Claude Skill | Claude Code (CLI) | Hands-on integration: edits files, runs commands, audits your repo. | CLI-only today. |
| Vouch Protocol AI Assistant | Vouch website + mobile app | Quick Q&A in the browser; signs real Vouch Protocol credentials live. | No access to your local code. |
| OpenAI Custom GPT | ChatGPT (Plus / Team / Enterprise) | Familiar UI for ChatGPT users. Optional Actions integration calls the hosted Vouch Protocol AI Assistant to sign. | Requires a paid ChatGPT plan. |
| Gemini Gem | Gemini (Free / Advanced / Workspace) | Google Workspace tools (Docs, Sheets, Gmail, Search). | No programmatic Actions. |

## Claude Skill

The Claude Skill teaches Claude Code how to use Vouch Protocol. Use it when
you want Claude to work on your code directly: edit files, run commands and
check your repo.

It covers the SDKs, how DIDs are named, the cryptosuite names and the common
integration patterns. The skill is a folder of Markdown reference files.
Claude reads the matching file before it answers a Vouch Protocol question.

### Install

In Claude Code, type these two lines:

```
/plugin marketplace add vouch-protocol/vouch
/plugin install vouch-protocol@vouch
```

Then run `/plugin` to check that it's enabled.

### Use the same skill in Codex

Codex reads the same skill format. Copy the skill's folder to the place Codex
looks in:

```bash
git clone https://github.com/vouch-protocol/vouch
mkdir -p ~/.agents/skills
cp -r vouch/claude-skill/skills/vouch-protocol ~/.agents/skills/
```

In Codex, start your question with `$vouch-protocol` to use it.

### Connect Codex or Claude Code to a protected server

To let the AI assistant use somebody's protected MCP server (such as one for their files or GitHub), run one command with
the grant you were given:

```bash
pip install "vouch-protocol[mcp]"
vouch init -y
VOUCH_GRANT=grant.json vouch connect https://tools.example.org/mcp
```

It connects, shows what each tool's calls will be signed for, saves that, and
prints one line for Codex and one for Claude Code:

```bash
codex mcp add files -- /full/path/to/vouch connect files
```

From then on `vouch connect` stands between the AI assistant and the server and
signs each tool call on the way. The AI assistant sees ordinary tools: no
credential argument and no words about signing.

- A call the grant does not cover is not sent. The AI assistant is told why.
- The screen says when the grant ends. In code a grant lasts 5 minutes unless
  you give `valid_seconds`; `vouch delegate` gives 1 hour unless you give
  `--valid-for`.
- A new grant in the same file, or a change in your own rules (`--policy`),
  counts from the next call on.
- For a server that is a program: `vouch connect -- python3 server.py`. That
  program does not get the agent's key settings, grant or policy.
- What is signed is what you saw when you connected, whatever the server says
  later. That includes the values the server fills in when a call leaves them
  out. `vouch connect files` in a terminal looks again and marks what changed,
  and it counts from the next call on.
- The notes on the screen say what your grant or your policy covers: `not in
  your grant`, or `only what your grant covers` for a part of a tool's calls.
- If the connection to the server breaks during a call, the AI assistant gets the
  answer when the server still has it, or an error that says whether the call
  may have run. If a server at a web address is started again, the next call
  goes on. A question it had asked the user is then closed, and the answer to it
  never counts for another one. A server that is a program belongs to the
  AI assistant: if it stops, start the connection again there.
- The target comes from the grant, or from `--target`, never from the server.
- `--resource 'read_report=reports/{path}'` signs a tool's calls for something
  else than the server says. That stays your choice when you look again, until
  `--resource 'read_report='` takes it back. `--policy FILE` adds rules of your own.
- `--cert`, `--cert-key` and `--ca` are for a server that asks for a certificate.
  The key file must open without a passphrase.
  Other files there count when the connection is started again in the AI assistant.
- An address starts with `https://`. `http://` is for a server on this computer.
- `vouch connect` alone lists the saved connections. They are in
  `~/.vouch/connections`. The signing key and its passphrase are not in them. What
  the user typed in the address or in the command is.
- Behind a company proxy, the printed lines carry the proxy settings along. One
  with a password in it is only named, to be given to the AI assistant's settings.
- In a script, add `--save`. A server that wants a login (OAuth or an API key)
  does not work with it yet.

### Let Codex or Claude Code sign

The skill explains Vouch Protocol. To let the AI assistant sign other things, on
request, add the MCP signer. This makes an identity and says what it may sign:

```bash
pip install "vouch-protocol[mcp-signer]"
vouch init -y
vouch policy init --signer --action read
```

The last command prints one line for Codex and one for Claude Code. Copy the one
you need. For Codex it looks like this:

```bash
codex mcp add vouch -- /full/path/to/vouch mcp-signer --policy /full/path/to/vouch-policy.json
```

### How it triggers

The skill loads when you mention any of these: `vouch-protocol`, `did:web`, `eddsa-jcs-2022`,
`mldsa44-jcs-2024`, `BitstringStatusList`, `LivePass`,
`Heartbeat Protocol`, and natural-language variants like "sign a credential
with Vouch Protocol" or "verify a Vouch Protocol credential".

### What's in the skill

Thirty-five reference files, one per topic. They cover the SDKs (`python-sdk.md`,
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

In Claude Code, run `/plugin marketplace update vouch`. In Codex, pull the
repository and copy the folder again.

If you copied the skill by hand:

**macOS / Linux**

```bash
cd vouch
git pull
cp -r claude-skill/skills/vouch-protocol ~/.agents/skills/
```

That is the place Codex looks in. For Claude Code, the last line is
`cp -r claude-skill/skills/vouch-protocol ~/.claude/skills/`.

The skill changes along with the protocol. Pull again whenever Vouch Protocol
releases a new cryptosuite or SDK shape.

### Claude Desktop / web app

Skills are a Claude Code (CLI) feature. On the Desktop or web app, do this
instead: paste the contents of `SKILL.md` and the `reference/*.md` files you
need into your project's Custom Instructions or system prompt.

## OpenAI Custom GPT

The Custom GPT brings Vouch Protocol into ChatGPT. Use it if your team already
works in ChatGPT.

The GPT's settings live in the `openai-gpt/` folder of the repo. You build your
own GPT by pasting the instructions and uploading the knowledge files. We don't
host a shared GPT, so anyone who needs one builds and owns their own.

### Build steps

1. Open https://chatgpt.com/gpts/editor and click Create.
2. Switch to the Configure tab.
3. Paste: Name (from `name.txt`), Description (from `description.txt`),
   Instructions (from `instructions.md`), Conversation starters (one
   per line from `conversation-starters.md`).
4. Upload all files in `openai-gpt/knowledge/` to the Knowledge section.
5. Capabilities: enable Web Browsing and Code Interpreter.
6. Optionally add Actions: paste `actions.yaml`, configure auth per
   `actions-auth.md`. This lets the GPT call the hosted Vouch Protocol AI Assistant's `/act` endpoint.
7. Save as Only me (private), Anyone with the link, or Public.

### Why publish the config instead of a shared GPT

A Custom GPT is tied to one OpenAI account. It changes owner when a company is
bought, and nobody can fork it. With the source in the repo, each team builds a
version it controls, checks and updates itself.

### Requires

ChatGPT Plus, Team or Enterprise. The Vouch Protocol content also works as
plain instructions in a free ChatGPT session. You just lose the Knowledge file
feature.

## Gemini Gem

The Gemini Gem brings Vouch Protocol into Gemini. A Gem is Google's version of
a Custom GPT. Use it if your team works in Google Workspace.

It uses Google Workspace tools when they help: Docs, Sheets, Gmail, Calendar,
Search.

### Build steps

The ready-made Gem, the Vouch Protocol Helper, is at https://gemini.google.com/gem/1uzc1aCAhxcRN9TCjPnQbw8WYPGPO4XSI?usp=sharing. To build your own:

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

It uses Google Workspace tools directly. Inside Gemini, the Gem can draft a
Google Doc with a quickstart, summarize a Sheet of credentials, or write a
Gmail draft. The GPT needs Actions for anything it writes outside ChatGPT.

The Gem asks before it writes anything in Workspace:

1. It drafts.
2. It shows you the draft.
3. It asks before creating or sending.

## Gemini CLI and Antigravity CLI

Use this to let Google's two terminal agents sign with Vouch Protocol. The `gemini-extension/` folder installs in both and connects them to `vouch-mcp-signer`, the Vouch Protocol MCP server (a small program the agent calls for signing).

The signing key stays in the server's process, so the model only ever sees signed credentials.

```bash
pip install vouch-mcp-signer   # the MCP server
vouch init -y                  # an identity in ~/.vouch
vouch policy init ~/.vouch/policy.json --signer --action send_email   # what it may sign
gemini extensions install https://github.com/vouch-protocol/vouch --path gemini-extension
```

The MCP signer reads the policy `--policy` names, else `VOUCH_POLICY`, else your own `~/.vouch/policy.json`. It never reads a `vouch-policy.json` only because it is in the folder it starts in, since that folder can be someone else's project. At start it prints which file it read; when it sees a `vouch-policy.json` it did not read, it names it with the `--policy` line that uses it.

For the Antigravity CLI, install the same folder as a plugin:

1. `agy plugin install <path to gemini-extension>`
2. `agy plugin enable vouch`

It brings an always-on rule and three skills: `vouch-sign`, `vouch-identity` and `vouch-session`.

At install, both ask for `VOUCH_KEY` and `VOUCH_KEY_PASSPHRASE` (kept in the keychain), `VOUCH_DID`, `VOUCH_POLICY` and `VOUCH_DIR`.

## Vouch Protocol AI Assistant (the chat on the website)

The Vouch Protocol AI Assistant is the chat helper on vouch-protocol.org and in the mobile
app. Use it for quick questions in the browser. It answers questions about
Vouch Protocol and signs real Vouch Protocol credentials when you ask it to.

It's open source, under `website-agent/` in the repo.

### Built from

- LLM: Anthropic by default (configurable: OpenAI, Gemini)
- RAG (looking up docs before answering): an in-process TF-IDF index over the canonical docs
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

The Vouch Protocol AI Assistant's DID (its public identity) is
`did:web:agent.vouch-protocol.com`. It resolves to
`https://agent.vouch-protocol.com/.well-known/did.json`, a file it serves
itself, from the signing sidecar's key.

To check a credential it signed, call `vouch.verify(credential)`. The issuer
key resolves from that DID.

Other agents can talk to it over A2A (the agent-to-agent protocol):

- `POST /a2a` takes a JSON-RPC 2.0 `message/send` request with text parts.
- It answers through the same retrieval and model path as the chat, with the
  same 4000-character limit.
- The reply carries its signed Vouch Protocol credential in
  `metadata.vouchCredential`.
- No actions are reachable through this endpoint.

Its A2A agent card (a public description of the agent) is at
`/.well-known/agent-card.json`. The card is signed with
`vouch.integrations.a2a.sign_agent_card` by the sidecar, which signs it again
each day it is asked for. It's valid for 30 days and lists `https://agent.vouch-protocol.com/a2a` as its URL.

### Privacy and safety

- The Vouch Protocol AI Assistant only sees what you type in chat.
- It refuses to operate on pasted private keys, JWKs, or mnemonics, and
  advises you to rotate the corresponding key.
- The signing key never enters the LLM process. It lives in the sidecar.
  Say a prompt-injection attack talks the LLM into leaking the key. There's
  no key in the LLM process to leak.
- It only signs intents in a small allow-list, so the LLM
  cannot mint arbitrary credentials.

### Run it yourself locally

You run three processes:

1. Sidecar: `python -m vouch_agent.dev_sidecar --did did:web:agent.example.com --port 8877`
2. Backend: `uvicorn vouch_agent.main:app --host 127.0.0.1 --port 8000`
3. Frontend: copy the React widget into your Next.js site, or use the
   standalone harness under `website-agent/standalone/` on port 3200.

Set `VOUCH_LLM_PROVIDER` to `anthropic`, `openai` or `gemini`, and set the
matching API key.

## Which one should I use?

- You're integrating Vouch Protocol into your code right now -> **Claude Skill**
- You want to try Vouch Protocol in your browser, fast -> **Vouch Protocol AI Assistant**
- Your team lives in ChatGPT -> **OpenAI Custom GPT**
- Your team lives in Google Workspace -> **Gemini Gem**

All four read the same documentation, so the answers match. Pick the one that
fits the tool you use every day.
