# Vouch Protocol Claude Skill

A Claude Code skill that turns any Claude session into a Vouch Protocol expert.
Once installed, Claude knows the SDK shapes, the cryptosuite ids, the
DID conventions, the delegation chain rules, the revocation model, and
the state-verifiability runtime, and reaches for the right file before
answering.

## What it does

When you ask Claude something like:

- "How do I sign an action with Vouch in Python?"
- "Generate a did:web setup script for our agent"
- "Why is my post-quantum credential failing to verify?"
- "Wrap this LangChain tool with Vouch"
- "Build a heartbeat session for my agent"
- "Add BitstringStatusList revocation to my issuer"

Claude loads the matching reference file, gives you working code, and
sticks to the protocol's conventions. No hallucinated field names, no
wrong cryptosuite ids, no made-up SDK methods.

## Install

This folder is a Claude Code plugin, published through the Vouch marketplace:

```
claude-skill/
├── .claude-plugin/
│   └── plugin.json
├── README.md                  (this file)
└── skills/
    └── vouch-protocol/
        ├── SKILL.md
        └── reference/         (the SDKs, delegation, post-quantum, revocation, ...)
```

### For Claude Code (recommended): the marketplace

```
/plugin marketplace add vouch-protocol/vouch
/plugin install vouch-protocol@vouch
```

Run `/plugin` to confirm it is enabled. The skill loads automatically when you mention Vouch topics.

### For Claude Code: manual

Copy just the skill folder into your skills directory:

```bash
# Linux / macOS / WSL
mkdir -p ~/.claude/skills
cp -r claude-skill/skills/vouch-protocol ~/.claude/skills/

# Windows (PowerShell)
New-Item -ItemType Directory -Force "$env:USERPROFILE\.claude\skills"
Copy-Item -Recurse -Force claude-skill\skills\vouch-protocol "$env:USERPROFILE\.claude\skills"
```

Restart Claude Code and run `/skills`; you should see `vouch-protocol` in the list.

### For Codex

Codex reads the same skill format. Copy the skill folder to the place Codex looks in:

```bash
mkdir -p ~/.agents/skills
cp -r claude-skill/skills/vouch-protocol ~/.agents/skills/
```

In Codex, start your question with `$vouch-protocol` to use it.

### For Claude Desktop / web app

Skills are a Claude Code feature today. If you're on the desktop or
web app, you can still use this folder as a knowledge dump: paste
`SKILL.md` and the relevant `reference/*.md` files into your project's
custom instructions.

## How Claude uses it

1. When a session starts, Claude reads the skill's name and its short
   description.
2. When your question matches one of the trigger phrases, Claude opens
   `SKILL.md`, and then the `reference/*.md` file about your topic, before
   answering.
3. Code blocks in the references are the canonical shapes; Claude
   reproduces them rather than guessing.

The skill is read-only context. It doesn't modify your project, doesn't
sign anything, doesn't install any SDK on its own. It just makes Claude
better at the protocol.

## Updating

**macOS / Linux**

From the marketplace, run `/plugin marketplace update vouch` in Claude Code. If you copied
the folder by hand, pull the repository and copy it again:

```bash
cd vouch
git pull
cp -r claude-skill/skills/vouch-protocol ~/.claude/skills/
```

For Codex, the last line is `cp -r claude-skill/skills/vouch-protocol ~/.agents/skills/`.

**Windows (PowerShell)**

```powershell
cd vouch
git pull
Copy-Item -Recurse -Force claude-skill\skills\vouch-protocol "$env:USERPROFILE\.claude\skills"
```

The skill versions itself with the protocol. When Vouch ships a new
cryptosuite id or a new SDK shape, update the skill alongside.

## Triggers (full list)

The skill fires on any of these (and many natural-language variants):

- `vouch-protocol`, `vouch protocol`, `@vouch-protocol-official/sdk`
- `pip install vouch-protocol`, `npm install @vouch-protocol-official/sdk`
- `did:web`, `did:key`, `did:vouch`, DID Document, Verifiable Credential
- `eddsa-jcs-2022`, `mldsa44-jcs-2024`
- BitstringStatusList, revocation registry
- LivePass, Heartbeat Protocol, trust decay, canary commitment
- Identity Sidecar, vouch-sidecar
- vouch-policy.json, `vouch policy`, `VOUCH_KEY`, `vouch.guard`
- delegation chain, parentProofValue

See `SKILL.md` for the full description string.

## Reporting issues

If Claude gives you a wrong answer that should be covered by the skill:

1. Note which file it pulled from (Claude will tell you, or check the
   `reference/` folder for the topic).
2. Open an issue: https://github.com/vouch-protocol/vouch/issues
3. Tag it `claude-skill`.

PRs that improve the reference files are welcome.

## License

Same license as the main Vouch Protocol repository (Apache-2.0).

## Framework integrations

The framework integrations ship in the main package, one extra for each:
`pip install "vouch-protocol[langchain]"`, and likewise `langgraph`, `crewai`,
`autogen`, `openai`, `a2a`, `goose`, `mlflow`, `safetensors`, `n8n`, `adk`,
`vertex` and `streamlit`. Each issues a verifiable credential per tool call, with
optional delegation back to a human principal, for example
`from vouch.integrations.langchain import sign_tools`. The MCP signer is
`pip install vouch-mcp-signer` (or the `mcp-signer` extra). Guards read one
policy file, `vouch-policy.json`; `vouch policy init --root yourcompany.com`
writes a starting one for grants from your company. A did:key agent also needs
both its public keys in that file.
