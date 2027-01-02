# Framework Integrations Reference

This page shows how to add Vouch Protocol to the agent framework you already use, and how to check calls on the receiving side.

It works with any framework, and adding it takes one line. You wrap your existing tools once. From then on, every tool call the agent makes is signed in Python before it runs. There's nothing for the model to remember and no prompt to write.

## Install

Each framework has an extra of the same name, so you install only what you use:

```bash
pip install "vouch-protocol[langchain]"
```

The extras are `langchain`, `langgraph`, `crewai`, `autogen`, `openai`, `a2a`, `goose`, `mlflow`, `safetensors`, `n8n`, `adk`, `vertex`, `streamlit`, `agent-framework`, `pydantic-ai`, `strands`, `llama-index`, `claude-agent-sdk`, and `all` for everything.

The receiving-side adapters have extras too: `mcp`, `fastapi` and `hasura`.

The framework code is under `vouch/integrations/`, and the imports are `from vouch.integrations.<name> import ...`.

## Identity is resolved automatically

Set up an identity once with `vouch init` (it saves to the keystore at `~/.vouch/keys`), or export two environment variables:

```
VOUCH_KEY   # the agent's private key: a key file path, kms:..., or the key itself
VOUCH_DID   # the agent's DID (e.g. did:web:agent.example.com)
```

- `vouch init --env` prints both lines to paste into your shell.
- `vouch init --yes` makes and saves an identity without asking questions.

After that, the signing layer finds the identity for you. It looks in this order:

1. an explicit signer,
2. `VOUCH_KEY` and `VOUCH_DID`,
3. the keystore.

So agent code needs no key plumbing.

## Three tiers of effort

```python
from vouch import sign_tools, signed

# Tier 1: wrap a list of real tools (one line)
agent.tools = sign_tools([charge_invoice, send_email])

# Tier 2: annotate a single tool
@signed(action="charge", target="api.payments.example.com")
def charge_invoice(invoice_id, amount): ...

# Tier 3 (decorator frameworks): sign every tool framework-wide
import vouch.integrations.crewai as vc
vc.autosign()
```

- `sign_tools` and `@signed` work everywhere.
- `autosign()` is available where the framework has a global tool decorator to patch (CrewAI, LangChain, AutoGPT, AutoGen).
- The signed credential for the most recent call is available via `vouch.current_credential()`.
- A tool can choose to see its own credential by declaring a `vouch_credential` keyword.

How `sign_tools` behaves:

- It signs sync and async tools alike, and an `async def` tool stays async.
- Each call is signed under the tool's own name. Arguments that come by keyword sign what the caller passes. The function gets the same values unless a decorator between them changes or converts them, as a validation decorator such as pydantic's `validate_call` does. To sign what the function gets, put the signing directly on the function. Arguments that come by position sign what the function gets only when the signing sits directly on the function, or the decorator around it keeps the function's signature, as `functools.lru_cache` does. Through a decorator that takes `*args`, such as a retry or tracing one, pass each argument by name: a call by position is refused, with a grant or without, and the error says what to do. A method signed outside such a decorator gets `self` by position, so when what it signs comes from its arguments, its calls are refused too: put the signing directly on the method.
- Pass `on_signed=` (a plain function of one argument) to receive each credential as it's signed. Nothing awaits it, so an async one is refused when the tool is made. It can sign things of its own, such as an audit note; the tool still runs with the credential made for its call.
- LangChain and LangGraph run each tool in a copy of the caller's context, so `current_credential()` works inside the tool body.
- For a tool signed by `sign_tools` (or `autosign()`), `current_credential()` also holds the credential right after `tool.invoke(...)` or `await tool.ainvoke(...)`.
- Inside an agent or a graph, the framework calls the tools itself. So use `on_signed` to collect credentials there.
- `SigningRefusedError` can be imported from `vouch.autosign` and from every framework module.

Signing needs an identity. A call that can't be signed doesn't run: it raises `SigningRefusedError`, and the message says what to fix. With no identity saved, that's "run `vouch init`". The same goes for a locked identity, a damaged one, a broken `VOUCH_KEY` and a signer that fails. After `vouch init`, an agent that's already running starts signing within about two seconds, with no restart. Fixed another problem with the identity (it was locked or damaged, several were saved and none was named, `VOUCH_DID` named one that isn't saved, or `VOUCH_KEY` was broken)? Restart the agent and it signs. Put `@signed` directly on the function, under your other decorators, so it signs the arguments the function gets and nothing runs before the call is signed.

When no identity is saved at all and you're at a terminal, the first signed call asks you once: "No Vouch Protocol identity is saved on this computer, so pay can't be signed. Create one now and carry on? [y/N]". A typed y makes the identity right there, the way `vouch init` makes it: saved in files only you can read, and locked with `VOUCH_KEY_PASSPHRASE` when that is set. The call then signs and runs. Enter alone, any other answer, no answer within 60 seconds or the end of the input refuses the call as before (or runs it unsigned, if the computer's admin account turned that on), and nothing asks again until the program restarts. Ctrl-C stops the program as usual, and the call does not run. It never asks without a terminal, in a container, inside a full-screen program, in CI (`CI` set), under a grant, or when an identity is saved but can't be used. Anything typed before the question shows up is thrown away, and the question never goes into the answer a framework hands back to a model. To type a passphrase, run `vouch init` first, and the question never comes.

Refusing is the default. Calls that can't be signed can run unsigned on a computer whose admin account turned that on. Only your computer's admin account can turn it on: `vouch unsigned run` prints the one line to run with `sudo`. Such a call then runs with no credential and one warning in the log for each kind of reason, such as no identity saved or a signer that fails. A call under a grant, or one refused for its own arguments (such as a path with a `..` part or an amount below zero), is still refused. `vouch unsigned refuse` prints the line that turns it back, and `vouch unsigned` prints which one is on. No code argument and no environment variable turns it on. The choice is a file only the admin account can write, named after your user in `/etc/vouch/unsigned-calls`. The question and `vouch unsigned` apply to the Python helpers; the TypeScript helpers always refuse.

With `parent_credential=grant` (a delegation grant from someone above you):

- A call outside the grant doesn't run. It raises `SigningRefusedError`.
- Each call is signed for its own arguments, never for the whole grant.
- Name what a call acts on with a template such as `resource="invoices/{invoice_id}"`.
- Without a `resource=`, `sign_tools(parent_credential=...)` raises `SigningRefusedError`. That's because the call's resource then defaults to its first argument, which doesn't sit under the grant's resource.
- `VOUCH_GRANT=grant.json` in the agent's environment does the same as `parent_credential=`, with no change to the code.
- Pass a helper made with `lead.helper(...)` as `signer=`, and each call is signed under the job card it holds (from 5.1.0). You pass no `parent_credential=` and no `resource=`. `guard=` checks and counts each call before the tool runs.

Inside `create_agent`, a refused call raises `SigningRefusedError` out of `agent.invoke` and `agent.ainvoke`. It isn't handed back to the model as a tool error, so catch it around the invoke call.

Install the SDK with `pip install vouch-protocol`. If you used the earlier packages named `vouch-langchain`, `vouch-langgraph`, `vouch-crewai`, `vouch-openai`, `vouch-a2a`, `vouch-goose`, `vouch-mlflow` or `vouch-safetensors`, install the extra of the same name instead. The function that wrapped tools, `protect`, is `sign_tools` in every framework module.

## CrewAI

```python
from vouch.integrations.crewai import sign_tools, autosign
from crewai import Agent

# One line: wrap the agent's real tools.
researcher = Agent(role="Researcher", goal="Find market data",
                   tools=sign_tools([market_research]))

# Or sign every @tool defined after this call.
autosign()  # patches crewai.tools.tool
```

A signed tool isn't restored from a CrewAI checkpoint, because it could sign as the wrong agent. Restoring one stops with an error that says so. Make the tool again after you load the checkpoint, and sign it with `sign_tools()`. A tool you didn't sign restores as before.

## LangChain

```python
from langchain.agents import create_agent
from vouch.integrations.langchain import sign_tools, autosign

# Wrap a list of LangChain tools (BaseTool/StructuredTool) or plain functions.
# Sync and async tools are both signed, under the tool's name.
seen = []
tools = sign_tools([search, fetch_page], on_signed=seen.append)
agent = create_agent(model, tools=tools)

# Or sign every @tool framework-wide.
autosign()  # patches langchain_core.tools.tool (falls back to langchain.tools.tool)
```

Call `autosign()` before any module runs `from langchain_core.tools import tool`. If a module imported `tool` first, `autosign()` warns and names it. Wrap those tools with `sign_tools([...])` instead.

Tools you load from an MCP server with `langchain-mcp-adapters` send the credential in the MCP request's `_meta`, where a Vouch Protocol protected server reads it. The model never sees it:

```python
from langchain_mcp_adapters.tools import load_mcp_tools
from vouch.integrations.langchain import SignEachCall

signing = SignEachCall(session, target="files", resource="{path}")
tools = await load_mcp_tools(session, tool_interceptors=[signing])
```

The two settings:

- `target=` is required. It's the target the server checks calls against, which is the `target` in its policy file (the server's name by default). It's never read from the server.
- `resource` is a template filled from each call's arguments. Copy it from the server: a protected server shows its own template in each tool's description. A function it uses instead isn't published.
  - `use_published_resource=True` takes the template from the server's tool list for you, and fills in the tool's defaults. Turn it on for a server you trust to describe its own tools.
  - A call that can't be signed under your grant is not sent. The message names the template the server publishes.
  - A fixed resource names none of a call's arguments. So it's signed for a tool called without arguments, and for any other call you pass `resource=` to say what it acts on.
  - When the server names the argument that holds what a call spends, that amount is signed too.
  - With no `resource=`, the credential covers the call's exact arguments. That's what a protected server expects by default.

Use one `SignEachCall` per server, and put it last in `tool_interceptors`.

- It refuses a call that `langchain-mcp-adapters` would send to a different server.
- It refuses every call when it can't see where the adapter would send one.
- It needs `langchain-mcp-adapters>=0.3,<0.4`.

With `MultiServerMCPClient`, hand it the same connections. Each call is signed for its server's name in that dictionary:

```python
connections = {"calendar": {...}, "notes": {...}}
signing = SignEachCall(connections=connections)
client = MultiServerMCPClient(connections, tool_interceptors=[signing])
tools = await client.get_tools()
```

## LangGraph

```python
from langchain.agents import create_agent
from vouch.integrations.langgraph import sign_tools, sign_node

# LangGraph tools are LangChain tools: wrap the tools for a ToolNode or create_agent.
agent = create_agent(model, tools=sign_tools([search, send_email]))

# Sign each graph node so the whole graph carries a signed trail.
# An async def node stays async.
@sign_node
def plan(state):
    ...

@sign_node(action="charge_card")
async def bill(state):
    ...
```

`create_agent` (from `langchain.agents`) replaces the deprecated `create_react_agent`. `SignEachCall` works in LangGraph the same way as in LangChain.

## AutoGen

AutoGen has no global tool decorator. But it registers tools through a module-level call, so `autosign()` patches that.

```python
import vouch.integrations.autogen as va
from vouch.integrations.autogen import sign_tools

# Wrap plain tool functions.
tools = sign_tools([execute_trade])

# Or sign every tool registered via autogen.register_function.
va.autosign()
```

A signed tool can't be saved with `dump_component()`, because AutoGen would load it back unsigned. This covers a tool made from a function you signed with `@signed`, and an agent that holds one. Save the tool before you sign it, and sign it again after you load it.

## AutoGPT

```python
import vouch.integrations.autogpt as vg
from vouch.integrations.autogpt import sign_tools

tools = sign_tools([execute_trade])

# Or sign every @command framework-wide.
vg.autosign()  # patches autogpt.command_decorator.command
```

## OpenAI

`vouch.integrations.openai` signs the tool (function) calls an OpenAI agent makes, so each action carries an identity you can check.

It works with:

- the OpenAI Python SDK function calling (Chat Completions and the Responses API),
- the OpenAI Agents SDK.

All of them call Python tool functions and describe a tool call as a name plus JSON arguments.

```bash
pip install "vouch-protocol[openai]"
```

```python
from vouch.integrations.openai import signed_tool, sign_tools, sign_tool_call

# Wrap the tool callables you dispatch to, so each execution is signed.
# Arguments are bound by name, whether passed by position or by keyword.
@signed_tool
def get_weather(city: str) -> str: ...

tools = sign_tools([get_weather, send_email])

# Or sign the model's requested call (name plus JSON arguments) before you run it.
for call in response.choices[0].message.tool_calls:
    credential = sign_tool_call(call)
    result = dispatch(call)
```

On the receiving side, a guard checks the call:

```python
from vouch import Guard
from vouch.guard.openai import check_tool_call

guard = Guard()   # reads vouch-policy.json
decision = check_tool_call(guard, call, credential)
if not decision.allowed:
    print(decision.reason)
```

With the OpenAI Agents SDK, sign the function and then make the tool: `function_tool(signed_tool(fn))`.

`sign_tools([...])` also takes a `FunctionTool` you already made. It signs the model's JSON arguments under the tool's name, and raises `TypeError` for anything it can't sign.

`check_tool_call` decides from the policy file. Who may call is in `trust`, and what each caller may do is in `rules`. A call that names an argument twice, such as `{"amount": 1, "amount": 1000}`, is refused, and `sign_tool_call` does not sign it. The same goes for arguments that are not JSON, and for arguments that nest lists and objects more than 64 levels deep.

`sign_tool_call` signs for the target `openai:tool` unless you pass `target=`. So that's the `target` in the policy that checks it. A guard accepts each credential once.

Identity is found automatically (an explicit signer, then `VOUCH_KEY` and `VOUCH_DID`, then the keystore), so agent code needs no key plumbing.

## Google Vertex AI and Agent Builder

Vertex tools are plain functions, so `sign_tools([...])` is the one-line path.

```python
from vouch.integrations.vertex_ai import sign_tools    # or vouch.integrations.google
tools = sign_tools([submit_claim, read_records])
```

## Google Agent Development Kit (ADK)

ADK has a fuller sidecar that signs every call, applies a risk policy, and writes an audit log. Use `protect_tools(...)` for the quick path, or `VouchIntegrator` with a custom `RiskPolicy`.

```python
from vouch.integrations.adk import protect_tools, VouchIntegrator, RiskPolicy, RiskLevel

def transfer_funds(amount: int, to_account: str) -> str:
    return f"Transferred {amount} to {to_account}"

# Quick path. block_high_risk=True decides by the tool's name: names that match
# the risk patterns (transfer, payment, delete, update and similar) raise
# PermissionError before the tool runs, so transfer_funds is refused here.
protected = protect_tools([transfer_funds], block_high_risk=True)

# Custom risk rules.
policy = RiskPolicy(custom_rules={"transfer_funds": RiskLevel.HIGH})
protected = VouchIntegrator(risk_policy=policy, block_high_risk=True).sign_tools([transfer_funds])
```

## Microsoft Agent Framework, Pydantic AI, Strands, LlamaIndex and the Claude Agent SDK

Five more Python frameworks have a wrapper, and Mastra has one in TypeScript. Each wrapper signs every tool call in code, before the tool runs.

| Framework | Install | Import from | Entry points |
|---|---|---|---|
| Microsoft Agent Framework | `pip install "vouch-protocol[agent-framework]"` | `vouch.integrations.agent_framework` | `sign_tools`, `signing_middleware` |
| Pydantic AI | `pip install "vouch-protocol[pydantic-ai]"` | `vouch.integrations.pydantic_ai` | `sign_tools`, `sign_toolset` |
| AWS Strands Agents | `pip install "vouch-protocol[strands]"` | `vouch.integrations.strands` | `sign_tools`, `signing_middleware` |
| LlamaIndex | `pip install "vouch-protocol[llama-index]"` | `vouch.integrations.llama_index` | `sign_tools` |
| Claude Agent SDK | `pip install "vouch-protocol[claude-agent-sdk]"` | `vouch.integrations.claude_agent_sdk` | `sign_tools`, `signing_hook` |
| Mastra (TypeScript) | `npm install @vouch-protocol-official/sdk @mastra/core` | `@vouch-protocol-official/sdk` | `signMastraTools` |

Pydantic AI, LlamaIndex and the Agent Framework need Python 3.11 or later. Strands and the Claude Agent SDK need Python 3.10 or later. On an older Python, the extra installs nothing.

What every one of them does on a call:

1. Signs the call as a Vouch Protocol credential.
   - The action is the tool's name.
   - The target is the one you give, else the granted target, else `<framework>:tool` (for example `strands:tool`, `mastra:tool`).
   - The resource is the one you give, else the JCS form of the call's arguments, which is what a guard compares by default.
2. Under a grant (`parent_credential=`), signs the call as a link of the grant's chain. So the grant can only narrow what the agent may do.
3. If the call can't be signed, the tool doesn't run. The model gets the refusal as the tool's answer, starting with `Refused by Vouch Protocol, so the tool did not run:`. Pass `on_refused="raise"` to raise `SigningRefusedError` instead. In TypeScript, the AI SDK wrapper's `onRefused: 'throw'` throws `AiSdkSigningRefused`.

A function you signed yourself with `@signed`, passed in with no settings of its own, is left as it is. It signs, or refuses, each call itself. Its refusal is an error from inside the tool, so the framework reports it like any tool error, and Pydantic AI stops the run. `on_refused` doesn't apply to it.

These wrappers don't run a tool unsigned on their own. A call is refused when:

- there's no identity (no `vouch init`, no `VOUCH_KEY`, no `signer=`),
- it reaches outside the grant,
- it spends more than the grant's `maxSpend`, or doesn't say what it spends under a grant that caps spend,
- the grant has expired.

Anything a wrapper doesn't know how to sign is refused with `TypeError` when you wrap it.

Every wrapper takes the same options:

- `signer`, `parent_credential`,
- `action` (a name, or a function of the tool's name),
- `target` and `resource` (a string, a template such as `"calendar:{user}/{day}"` filled from the arguments, or a function),
- `amount` (the argument that holds what a call spends),
- `valid_seconds`,
- `on_signed` (if it raises, the call is refused),
- `on_refused` (a function you signed with `@signed` refuses for itself, so it doesn't use this).

The tool body reads its credential with `vouch.current_credential()`.

```python
import vouch
from vouch.integrations.strands import sign_tools

grant = vouch.delegate(action="read_day", target="calendar",
                       resource="calendar:alice", to=agent_did, signer=person)
tools = sign_tools([read_day], parent_credential=grant, resource="calendar:{user}/{day}")
```

Framework notes:

- **Agent Framework**: `sign_tools` copies each `FunctionTool` (or plain function) and signs the arguments the framework validated. `signing_middleware(...)` is function middleware that signs every call, MCP tools (`MCPStdioTool`, `MCPStreamableHTTPTool`) included.
- **Pydantic AI**: `sign_tools([...])` makes a signed toolset from functions. `sign_toolset(toolset)` wraps any toolset, an MCP server included. Tools registered with `@agent.tool` aren't wrapped, so pass them through `sign_tools` instead.
- **Strands**: `sign_tools` wraps tools. `signing_middleware(...)` registered on `ExecuteToolStage` signs every call, `MCPClient` tools included, after any Input middleware has run. A refusal comes back as an error tool result.
- **LlamaIndex**: `sign_tools` takes `FunctionTool` objects, plain functions and other tools (`QueryEngineTool`, the tools `McpToolSpec` loads), and signs both the sync and the async path. A workflow `Context` argument isn't signed.
- **Claude Agent SDK**:
  - `sign_tools` signs your own tools before `create_sdk_mcp_server` serves them (a refusal is an error result).
  - `signing_hook(...)` is a `PreToolUse` hook that signs every call, built-in tools and external MCP servers included. A call that can't be signed is denied, with the refusal as the reason. The hook never raises.
  - Keep `on_failure="block"` on its `HookMatcher`, and put it last, after any hook that rewrites the input.
  - Claude Code names an MCP tool `mcp__<server>__<tool>`. `action=mcp_server_action("calendar")` signs the tools of that server under their own names.
- **Mastra**: `signMastraTools(tools, options)` takes the record of tools made with `createTool` and returns a new record. Each tool keeps its class. The tool runs only with the credential the signer made for that very call, and its context carries it as `vouchCredential`. The options are those of `signAiSdkTools`. `@mastra/core` is an optional peer dependency.

Where a framework has two entry points (a tool wrapper and a middleware or hook), use one of them per tool, so each call is signed once.

Offline examples for each are `examples/05_integrations/11_agent_framework.py` to `16_mastra.ts`. The full guide is `docs/integrations/agent-frameworks.md`.

## Verifying on the receiving side

Verification is one line too. It's the other half of `sign_tools`.


```python
import vouch

# A did:web agent's keys are read from its web document, so name it and check.
ok, passport = vouch.verify(credential, trusted_root=["did:web:agent.example.com"])

# A did:key agent signs with two keys, and its name holds only one. Pass both.
ok, passport = vouch.verify(credential, public_key=agent_public_key,
                            mldsa_public_key=agent_mldsa_key)
```

To apply a policy file to a plain verification, pass `policy=`: `vouch.verify(credential, policy=load_policy())`. A credential from an issuer the policy doesn't trust comes back not valid. So does one whose action, target and resource the policy's rules don't allow. With a policy, check a delegation grant with `as_grant=True`.

For anything that decides whether a call may run, use a guard (a check that sits in front of the call). Every receiving adapter on this page (functions, MCP servers, web routes, Hasura, OpenAI tool calls and A2A cards) sits on one engine, `Guard(policy).check(credential, Call(...))`, and reads one policy file, `vouch-policy.json`.

### One policy file

```bash
vouch policy init --root yourcompany.com
vouch policy check
```

- `vouch policy init --root yourcompany.com` writes a policy for grants from your company. An agent holding a grant from that root may call, and may do what its grant allows.
- An agent with a web address identity (did:web) needs nothing more. A did:key agent signs with two keys, and its name holds only one, so also add both keys under `trust.keys`, for every signer:

  ```json
  "trust": {
    "roots": ["did:key:z6MkOwner..."],
    "keys": {
      "did:key:z6MkOwner...": {"ed25519": "z6MkOwner...", "mldsa": "u..."},
      "did:key:z6MkAgent...": {"ed25519": "z6MkAgent...", "mldsa": "u..."}
    }
  }
  ```

  For a did:key, the `ed25519` value is the part after `did:key:`. `vouch whoami --mldsa-key` prints the `mldsa` value of a saved identity.
- `--action read_file` and `--resource reports` narrow it. A web service also needs `--target api.example.com`, the name callers sign for. An MCP server uses its own name.
- `--except reports/private` keeps one part of `--resource` closed. Give it more than once to keep more parts closed (see "Keep part of it out" below). (`except` and `--except` are new in 5.0.0; not in 4.4.1)
- `vouch trust partner.com` adds another root to the policy in use, and `vouch untrust partner.com` takes it out. Both change only the lines they must, in JSON and in YAML, and keep your comments. Restart a running server afterwards.
- `vouch policy check [FILE]` loads the file and lists every problem with its place in the file. `--show` also prints the policy as it was read.

A service looks for the file at the path you pass, then `VOUCH_POLICY`, then `./vouch-policy.json`.

Python and TypeScript also read `.yaml` and `.yml` (Python needs `pip install "vouch-protocol[yaml]"`). Go reads JSON only.

Its sections are `trust`, `credential`, `checks`, `rules`, `freshness`, `network`, `heartbeat` and `signing`. Here's a small file for an API that trusts one issuer:

```json
{
  "version": 1,
  "target": "api.example.com",
  "trust": { "issuers": ["did:web:agent.example.com"] },
  "rules": [
    {
      "did": "did:web:agent.example.com",
      "allow": [{ "action": "charge", "resource": "invoices/**" }]
    }
  ],
  "credential": { "maxLifetime": "10m" }
}
```

Unknown keys, duplicate keys, `NaN` and a file other users can write to are refused. Every problem is listed with its JSON pointer (its exact place in the file). Text that isn't valid JSON is named by line. A JSON Schema ships at `schemas/vouch-policy-1.json`.

### What every guard does

- Each call made under a grant is held to the policy's rules, one call at a time. A grant is never the credential for a call: to check one on its own with `vouch.verify`, pass `as_grant=True`.
- A credential that ends while it is being checked is refused.
- A credential may last one hour at most by default (`credential.maxLifetime`, never more than 12 hours).
- The credential is bound to the exact call: the action, the target and the resource are always compared exactly.
- Each accepted credential is remembered and works once. It's marked used only after every other check passed, so a refused call doesn't use it up.
- Rules always apply. A guard that has no rules doesn't start.
- The resource is `METHOD <url>` with an upper-case method. A POST, PUT or PATCH credential covers the body too (`POST <url>#sha256:<hex>`, an empty body hashes zero bytes), and so does a DELETE that has a body. `bindBody: false` (`bind_body=False` in Python) leaves it as `METHOD <url>`.
- With `trust.roots` set, an issuer you didn't list is accepted when it holds a delegation chain from a root, within its grant (`acceptDelegates`). A credential with no chain is accepted only from a root itself.
- A credential travels in the `Vouch-Credential` header, sent once (a LivePass in `Vouch-Live-Pass`). A request that sends two credentials is refused.
- For a POST, PUT, PATCH or DELETE with a JSON body the credential can go in the body, as `{"vouchProtocol": {"credential": {...}}, ...}`, with `livePass` and `sessionProof` beside it. No header limit applies there, and many servers stop a header at 8 KB. Give `http_resource` (`httpResource` in TypeScript) the body as a dict, and it signs the other members. A request that uses the body and a header is refused. A route with its own `resource`, or with `bind_body=False`, does not look in the body, as the signature does not cover it: `looked_in_body` in the answer is False, so use nothing from `vouchProtocol` there. `body_credential=True` (`bodyCredential: true` in TypeScript) takes a credential from the body there too, and the guard then refuses a body it cannot read whole as JSON. (New in 5.1.0.)
- Blocking a DID is revocation: give the guard a revocation registry (`Guard(policy, revocation_registry=registry)`).
- A refusal carries one of a fixed list of strings (`vouch.guard.REASONS`), such as `no credential` (none was sent), `credential not readable` (one was sent, damaged), `untrusted issuer`, `credential did not verify`, `credential does not match request`, `credential already used`, `credential revoked`, `no live session`, `trust below threshold`, `authority not fresh`, `no matching rule` and `resource outside scope`. When a chain of grants is the problem, or a credential was already used, it also has a fixed `code`, such as `scope_exceeds_parent` or `nonce_replay`.
- Over HTTP they map to 401 (caller not established), 403 (not allowed), 503 (guard couldn't answer) and 413 (too large).
- How fresh a caller's authority must be is set in the policy's `freshness` section (tiers `routine`, `sensitive` and `critical`), with the trusted vitals services in `heartbeat.vitals` and `heartbeat.quorum`.

### Guard a plain function


```python
import json
from vouch import AgentIdentity, Guard, load_policy
from vouch.exceptions import Refused
from vouch.guard import call_resource, current_passport, require

agent = AgentIdentity(persist=False)
json.dump({
    "version": 1,
    "target": "ledger",
    "trust": {
        "issuers": [agent.did],
        # A did:key name holds one key of the two, so pin both.
        "keys": {agent.did: {"ed25519": agent.signer.get_public_key_multikey(),
                             "mldsa": agent.signer.public_key_mldsa_multikey()}},
    },
    "rules": [{"did": agent.did, "allow": [{"action": "transfer", "resource": "**"}]}],
}, open("vouch-policy.json", "w"))

guard = Guard(load_policy("vouch-policy.json"))

@require(guard)
def transfer(amount: int, to: str, *, credential: str = "") -> str:
    return f"{current_passport().issuer} sent {amount} to {to}"

# The credential names the function and its exact arguments.
resource = call_resource({"amount": 10, "to": "bob"})
credential = agent.sign(action="transfer", target="ledger", resource=resource, valid_seconds=60)
print(transfer(10, "bob", credential=json.dumps(credential)))

try:
    transfer(99, "bob", credential=json.dumps(credential))
except Refused as err:
    print(err.decision.reason)        # credential does not match request
```

`AgentIdentity` holds an identity and signs with it.

- `require(guard, action=..., resource=...)` guards one function, and `require_all(guard, functions)` guards several.
- The credential comes in the `credential` keyword.
- A refusal raises `vouch.exceptions.Refused`, and its `.decision` says why.
- To decide a call yourself, use `guard.check(credential, Call(action=..., resource=...))`. It returns a `Decision` with `.allowed`, `.reason`, `.detail`, `.passport` and `.rule_id`.

### Guard a web route

For a web service, install the FastAPI extra: `pip install "vouch-protocol[fastapi]"`.

The route guard does this before the handler runs:

1. reads the credential from the `Vouch-Credential` header, or from `vouchProtocol` in a JSON body,
2. verifies it,
3. checks that it names this exact call,
4. answers 401, 403, 503 or 413 if anything fails.

```python
from fastapi import Depends, FastAPI
from vouch.guard.fastapi import RouteGuard

app = FastAPI()
route_guard = RouteGuard()      # one per app; reads vouch-policy.json

@app.post("/charge")
async def charge(passport=Depends(route_guard(action="charge"))):
    return {"agent": passport.issuer}
```

The caller signs a credential for the exact request and sends it in a header. The resource is the upper-case method and the URL. For a POST, PUT or PATCH (and a DELETE that has a body), a digest of the body follows. `http_resource` builds it:

```python
import json
from vouch import AgentIdentity
from vouch.guard import http_resource

caller = AgentIdentity(persist=False)      # in your deployment, the issuer is a separate service or agent
body = b'{"amount": 10}'
credential = caller.sign(
    action="charge",
    target="api.example.com",
    resource=http_resource("POST", "https://api.example.com/charge", body),
    valid_seconds=60,
)
headers = {"Vouch-Credential": json.dumps(credential)}
```

For a route that reads, say what it acts on with a template. It's filled from the route's path parameters, so a grant for `reports` covers it. The signature then covers that resource, and not the body or the query:

```python
@app.get("/reports/{name}")
async def read(passport=Depends(route_guard(action="read", resource="reports/{name}"))):
    return {"agent": passport.issuer}
```

The guard won't be built until the policy says who may call it. Use one of these in `trust`:

- `issuers`: only these DIDs, with their keys found from the DID (offline for a `did:key`, from the DID document for a `did:web`).
- `keys`: a map of DID to public Multikey, checked offline.
- `roots`, with `acceptDelegates`: issuers, or the start of delegation chains, you trust.
- `allowAnyIssuer`: a deliberately open endpoint, where any caller with a key that resolves (a fresh `did:key` is enough) is accepted. The rules still apply.

Other options:

- `resource=` on the dependency gives a fixed string, a template, or a function of the request, in place of the URL.
- `amount="body:total"` names what a request spends, here `total` in the JSON body. Write the place your route reads: `body:total`, `path:total` or `query:total`. A spending cap (`maxSpend`) in the caller's grant then holds for it. The member has to be at the top of the body, not inside another one. A request has to say it once, as a number, in the place the route reads, and nowhere else. A name such as `Total` counts as somewhere else. If it leaves the amount out, your route's own default counts, and without a default the request is refused. On a route that also takes the `Request` itself, or a body of any shape, the request has to say the amount, under the name in `amount=`, because that code may have a default of its own. The guard reads a JSON body through your route's own models, so a default, an alias or a choice between two models counts as your route sees it. Those models run only after the caller's signature and permission are checked. An amount that a function in `Depends()` changes counts as the request says it, so do such arithmetic in the route. A route that uses the name for two things, such as a query flag and a body member, or doesn't read it at all, raises an error that says what to change. A plain `total` works too: it is the place the route declares. For a route that declares nothing and reads the `Request` by hand, it is the path parameter of that name, or else a member of the JSON body, or a query parameter on a GET. When the guard reads such a name outside the path, it logs once what to write. A POST that reads the query by hand needs `query:total`. Names such as `[total]` and `order.total` count as said too. Beside an amount in the URL, a body the guard cannot look into, such as an upload read by hand, is refused. Write `body_has_no_amount=True` when the route never takes the amount from its body.
- `bind_body=False` leaves the body out. A route that takes a form or an upload needs this or `resource=`, because FastAPI has read the body before the guard runs.
- `credential.maxBytes` (default 256 KiB) caps what the guard reads. A header or body over it answers 413.

A guard remembers every credential it accepts until it expires. So the second use answers 401 with `credential already used`.

That memory belongs to one process. With several workers, give them one store in the policy: `"network": {"replayStore": "redis://..."}` (needs the `redis` extra).

## Delegation: principal to agent in one line

A person or supervisor (the principal) grants an agent narrow authority. Every action the agent signs is chained under that grant.

The protocol makes sure a worker can only narrow the authority, never widen it. A call outside the grant doesn't run: it raises `SigningRefusedError`.


```python
import vouch

grant = vouch.delegate(action="charge", target="api.payments.example.com",
                       resource="invoices", to=agent_did, signer=principal_signer)

# Name the action, the target and what each call acts on. The resource sits
# under the grant's resource and is filled from the call's own arguments.
agent.tools = vouch.sign_tools(
    [charge_invoice], parent_credential=grant,
    action="charge", target="api.payments.example.com",
    resource="invoices/{invoice_id}",
)
```

`parent_credential=` also works on `@signed` and `sign_intent`. Pass the delegate's DID as `to=`. A child credential can only be issued by the delegate the grant names, and only within the grant.

## Policy rules: action, target, resource

Rules say which DID may do what. They match the same three fields a Vouch Credential binds in its intent: `action`, `target`, and `resource`. They're the `rules` section of the policy file, and every guard applies them:

```json
{
  "version": 1,
  "target": "files",
  "rules": [
    {
      "did": "did:web:agent.example.com",
      "allow": [{ "id": "read-reports", "action": "read_file", "resource": "reports/**" }]
    }
  ]
}
```

How a rule reads:

- Each entry names a DID and the things it may do. The DID `"*"` matches any DID the `trust` section accepts.
- An optional `id` names the rule in the logs.
- An optional `tier` sets the freshness tier for the calls the rule allows.
- In a resource pattern, `*` matches exactly one path segment and `**` matches any number. So `reports/**` covers `reports/q3.txt` and `reports/2026/q3.txt`, but not `secrets/keys.txt`.
- Resources are tidied up before matching. So a path like `reports/../etc/passwd` can't slip through a `reports/**` rule.

Write a web address as `scheme://host/path`. These rules hold for it:

- The path and the query (everything from the first `?` or `#`) are matched apart. So a `*` in the path never reaches into the query.
- A rule with no query that ends in `*` or `**`, such as `GET https://api.example/items/*`, covers any query. Any other rule with no query covers no query.
- To allow `GET https://api.example/items` with or without a query, write `GET https://api.example/items?**`.
- In a query, `*` covers one value and stops at `/`, `&`, `;` and `#`. So `?q=*` allows `?q=cats` but not `?q=cats&page=2`.
- A `**` at the end of a query covers the rest of it. So `?q=**` allows `?q=cats` and `?q=cats&page=2`.
- A guarded POST, PUT or PATCH ends in `#sha256:...` for its body. Allow it with `POST https://api.example/items#*`.
- A `/` at the end of the path counts. `/api` and `/api/` are two addresses, and `/api/**` covers both.
- A web address with a `.` or `..` part, such as `https://api.example/a/../b`, is refused. `?v=1.2` is fine.
- A path with `//` or an encoded slash (`%2F`) is refused, so no rule can allow it.
- The host is a name or an `[IPv6]` address, with an optional `:port`.
- `http`, `https`, `ws`, `wss`, `ftp` and `file` addresses have no user name. Other schemes may have one, as in `ssh://git@github.com/org/**`, or an empty host, as in `sqlite:///data/**`.

Anything that doesn't match a rule is refused, and so is a policy file that doesn't load.

### Keep part of it out

An entry can leave part of what it allows out, with an `except` list. Say an agent may read the `reports` folder, but two files in it hold salaries and passwords:

(`except` and `--except` are new in 5.0.0; not in 4.4.1.)

```json
{
  "action": "read_file",
  "resource": "reports/**",
  "except": ["reports/salaries.csv", "reports/passwords.txt"]
}
```

The agent can read `reports/q3.txt` and `reports/2026/q3.txt`. It can't read either file in the list. The command line writes the same rule:

```bash
vouch policy init --root yourcompany.com --action read_file --resource reports --except reports/salaries.csv --except reports/passwords.txt
```

What an `except` does:

- It wins over every allow for the same action and target. An `except` holds for the calls its own entry covers. For those calls, no other entry can open the files again: not one in the same block, not one in the `"*"` block, and not the rules of an agent you hand authority to. Written under your own DID, it holds for every agent that works under your grant.
- It closes the files to one tool at a time. An `except` on a `read_file` entry does not stop `delete_file`. To keep the files closed to every tool, put the same `except` on each entry that reaches the folder. Don't add an entry whose action is `*` only to hold the `except`: that entry also lets every tool use the rest of its resource.
- It covers everything under a name. So `reports/private` keeps the whole `private` folder closed, the same as `reports/private/**`.
- It covers a name in either case. So `reports/SALARIES.csv` is refused too, and so is `file:///reports/salaries.csv`. Give an `except` for each name the server uses for a file, such as a link to it.
- The call must be in a strict form. Where an `except` holds, a call must name a plain path such as `reports/q3.txt` or `/etc/hosts`, whose parts hold only letters, digits, `.`, `_` and `-`, or an https address with a host name, such as `https://api.example/items?page=2`. Anything else is refused there: a space, an escape such as `%70`, a wildcard, a quote, a shell sign such as `$HOME` or `~`, a letter outside plain ASCII such as the `é` in `résumé.pdf`, a port, or an IP address in a web address. A call that has no resource of its own and signs its arguments instead is refused too. This holds for every call the entry's action and target cover, also outside the folder. So with the rule above, every `read_file` call must name a plain path, and a tool that signs only its arguments needs a resource of its own, as in `resource="reports/{path}"`.
- The refusal says nothing more. A refused call gets the usual `resource outside scope`, with no detail about the `except`. Only the server's log names the entry, and it says which forms are allowed when a call wasn't in one.
- Signers keep to it too. The MCP signer and the sidecar won't sign a call it covers, even with `signing.allowAnyAction` on. They won't issue a grant that reaches into it either, such as a grant for all of `reports`. A guard still takes such a grant, like the one `vouch policy init` suggests next, and refuses only the calls into the two files.
- It sits in a block a caller can match: a block for a DID such as `did:web:me.example`, or the `"*"` block. If it isn't, the policy doesn't load, and the error says what's wrong.

In a web guard (the FastAPI guard and the TypeScript `checkRequest`), the client picks the host it sends. So there an `except` covers its path on every host. An `except` that names only a host, such as `169.254.169.254`, then refuses every request its entry covers. Put it on the entry for the tool that fetches web addresses, with its own action or target.

The starter check files from `vouch onboard` look at the action alone, so they don't start on a policy with an `except`. Use a guard there.

In code, pass the DIDs of the caller's grant chain, root first, as `chain` to `rules.check` (`CheckChain` in Go). Leave it out, and the `except` lists of every block hold. `rules.fence_hit(...)` (`fenceHit` in TypeScript, `FenceHit` and `FenceHitChain` in Go) names the entry whose `except` holds for a call, and `decision.not_plain` (`notPlain`, `NotPlain`) says when a call was refused for not being in a strict form. If your code builds a web address from the request's Host header, pass `any_host=True` (`{ anyHost: true }` in TypeScript), or use the guard, which does this for you.

To check a rule on its own:

```python
from vouch.policy.rules import load_policy_rules

rules = load_policy_rules(
    [{"did": "did:web:agent.example.com",
      "allow": [{"action": "read_file", "resource": "reports/**"}]}],
    default_target="files",
)
decision = rules.check("did:web:agent.example.com", "read_file", "files", "reports/q3.txt")
if decision.allow:
    run_the_tool()
```

`decision.reason` is one of a small set of fixed strings you can log and alert on: `no matching rule`, `resource outside scope`, `unknown did`, `invalid resource`, `malformed rules`.

The Python, TypeScript and Go rule matchers are checked against the same shared decision vectors. So a rule means the same thing in every language.

## A Vouch-protected MCP server

`vouch.guard.mcp.FastMCP` is a drop-in replacement for the MCP SDK's own server: `MCPServer` on mcp 2.x, `FastMCP` on mcp 1.x. Use it to make sure no tool on your MCP server (such as one for your files or GitHub) runs without a valid credential.

Every tool registered on it is protected by default, whether it's added with `@mcp.tool()`, `mcp.add_tool(fn)` or `FastMCP(tools=[...])`. Before the tool body runs, a call has to arrive with a Vouch Credential that:

1. verifies,
2. comes from a trusted issuer,
3. authorises that exact call,
4. passes your rules.

Install it with `pip install "vouch-protocol[mcp]"`.

It works with both lines of the MCP Python SDK. mcp 2.x speaks the newest revision of MCP (2026-07-28) and needs Python 3.11 or newer. mcp 1.x, from 1.24 on, speaks the revisions before it. pip picks the line that fits your other packages, and your code is the same on both. Settings such as `host=`, `port=` and `stateless_http=True` still go to `FastMCP(...)`. To serve the app under a path on mcp 2.x, mount it there, such as `Mount("/tools", app=mcp.sse_app())`: it finds its own path.

In the newest revision a call can come with no session, and a tool can ask the caller a question. The caller then sends the same call again with the answer. Each of those calls needs a credential of its own, used once, so one credential never covers two rounds. `vouch connect` signs each round, at most three for each call you start. Identical calls that the server gives the same request state share them. From your own code on mcp 2.x, call with `allow_input_required=True`, then send the answer with `input_responses=` and `request_state=` and a new credential. A later round that reuses a credential is refused, and the refusal says that each round of a call needs a new credential. A credential covers the call: the tool, the target and the arguments. So let the tool itself act on the answer. On mcp 2.x a parameter can be worked out for the tool, such as a question for the user (`Annotated[..., Resolve(...)]`). The SDK does that after the call is checked. Everything else of yours runs after the check too: the tool's own checks on its arguments, the server's middleware and its extensions. A credential covers what the client sent, so a worked-out value isn't part of it. Each server checks every call itself, so a gateway and the server it passes calls on to, in the same program, each check them with their own rules.

```python
from vouch.guard.mcp import FastMCP     # replaces: from mcp.server import MCPServer
                                        # (or from mcp.server.fastmcp import FastMCP on mcp 1.x)

mcp = FastMCP("files")                   # reads vouch-policy.json

@mcp.tool(resource="{path}")
def read_file(path: str) -> str:
    return open(path).read()
```

The server finds its policy in one of these ways:

- `vouch-policy.json` in the folder it runs from,
- `VOUCH_POLICY`,
- you pass `FastMCP("files", policy=...)` or `FastMCP("files", guard=...)`.

A policy that says nobody may call (no `trust.issuers`, `trust.keys` or `trust.roots`), or has no rules, stops the server from starting. So it never starts unprotected.

To protect a server you built another way, call `vouch.guard.mcp.guard_server(server, guard=Guard(policy))`. It guards every tool on it. A server with a tool that reached the SDK some other way refuses to run, and refuses a call to that tool.

Say what its tools act on in the same call, by tool name:

```python
guard_server(server, resource={"read_report": "reports/{path}"})
```

`amount={"pay": "amount"}` does the same for the argument that holds what a call spends. If one of them names an argument the tool doesn't have, the server says so in its log and refuses the tool's calls.

More on how `guard_server` works:

- A server built on the SDK's low-level `Server` is guarded at the handler for `tools/call`. So every call goes through the guard first, including a handler registered after `guard_server()`.
- `guard_server()` raises `TypeError` for an SDK server whose dispatch it can't reach, and never marks such a server as guarded.
- Calling it again on the same server does nothing. With other settings than the first time it raises `ValueError`, because they wouldn't count.
- A tool function already protected by one server and registered on another is checked against the second server's own policy.
- The guard never removes a decorator of yours. Put your decorators on the function first, then register it. A function that is already guarded inside another decorator is refused when you register it, and the message says what to do.

A tool opts out with `@mcp.tool(unprotected=True)`. That logs a warning when it's registered and on every call.

Resources and prompts aren't checked. They're served as the SDK serves them. So keep anything that acts, or reads something sensitive, in a tool.

By default, a credential authorises one call with one set of arguments. It may be signed for the arguments as the client sent them, or with the tool's default values filled in.

`resource=` says what a call acts on instead, as a path. The template `"reports/{path}"` is filled in from the call's arguments. That's what lets a grant for `reports` cover the tool, and a rule match whole folders:

- Every name in `{}` must be an argument of the tool. That's checked when the tool is registered.
- A tool that takes arguments needs a template that names one. Under one that names none, such as `"reports"`, the server still starts, its log names the tool and shows a template that works, and every call to that tool is refused. A tool that takes no arguments can use one. A guarded function (`require`, OpenAI's `check_tool_call`, `requireGuard` in TypeScript) keeps the same rule. For a method, `self` or `cls` doesn't count when it holds the object (or class) the method is called on. Any other value there counts.
- A value fills in one name. One that holds `*` is refused, because a rule reads `*` as a pattern for many names. A `resource` function gives one name too, in the tool, function and HTTP route guards. A tool that signs all its arguments takes `*` in a value as it is, and so does `vouch.verify` with a policy.
- The argument has to be text, a number, or true or false. A call where it's missing, null, a list or an object is refused.
- What you wrote stays in charge. After `reports/`, a value can't be a place of its own such as `/etc/passwd` or `https://...`. A value can't have a `.` or `..` part, and can't hold the character that ends its field. So put the argument that may hold a `/` last: `files/{limit}/{path}`.
- Put a character such as `/` between two fields, so that one text stands for one call.
- The signature covers what the template names and nothing else. With `pay/{to}` the amount isn't signed for, so add `amount="amount"` (below), or write `pay/{amount}/{to}`. At start the server names each argument a template leaves out.
- A list, an object, or an argument a call may leave out and that has no default has no place in a template. At start the server names one that does. For a tool that takes one, `resource=` can be a function of the arguments, for example `resource=lambda args: args["path"].lower()`. A function gets the arguments as JSON values, the way a client sends them, also when your code calls the tool function itself. So for a tool `ship(order: Order)` it reads `args["order"]["id"]`. If your callers don't need a grant, leave `resource=` out: the signature then covers every argument.
- The server shows the template to every client, in the tool's description and in the tool's `_meta` under `com.vouch-protocol/intent`. A guarded tool with no `resource=` shows `{"arguments": "all"}` there. A function can't be shown, so tell your clients what it returns.
- When your policy has `trust.roots`, the server names at start each protected tool with no `resource=`, because a grant for a path can't cover it.

For a tool that spends, the company writes the most one call may spend into the grant:

```bash
vouch delegate --to AGENT_DID --action pay --resource pay --max-spend 100 --out grant.json
```

On the server, name the argument that holds the amount:

```python
@mcp.tool(resource="pay/{to}", amount="amount")
def pay(to: str, amount: int) -> str:
    return f"paid {amount} to {to}"
```

The client then states the same amount: `sign_intent("pay", ..., amount=50)`. So when a grant says an agent may spend at most 100 (`maxSpend`), it can't state 5 and pay 5,000. The tool's listing tells agents which argument counts. If a capped grant arrives and you haven't named the amount, the server says so in its log, once for each tool.

### How the client gets a credential

In Python, one line signs a call and sends it:

(`call` is new in 5.0.0.)

```python
result = await agent_id.call(session, "read_file", path="reports/q3.txt", target="files")
```

- `agent_id` is a `vouch.AgentIdentity`. `session` is an MCP `ClientSession`, or on mcp 2.x a `Client`.
- It reads what the server publishes for the tool, in the tool's `_meta` under `com.vouch-protocol/intent`, and signs exactly that: the filled-in template, or every argument when the server says `{"arguments": "all"}`.
- Each call, and on mcp 2.x each round of a call (up to three rounds for one call), gets a new credential that lasts 60 seconds.
- `target=` is never read from the server. Under a grant it can be left out, and the grant's target is used. Pass the grant as `parent_credential=`, or set `VOUCH_GRANT`.
- When the server says nothing clear about the tool, when the arguments don't fit, or when the grant doesn't cover the call, it raises `vouch.exceptions.CallNotSent` and sends nothing.

By hand, the client signs each call itself. It sends the credential in the MCP request's `_meta`, under `com.vouch-protocol/credential` (`vouch.guard.CREDENTIAL_META_KEY`). That keeps it out of the model's sight.

The credential's fields:

- action: the tool's name,
- target: the policy's `target` (the server's name by default),
- resource: the tool's `resource=` template filled in, or the call's arguments as JSON when the tool has none.

```python
from vouch import sign_intent
from vouch.guard import CREDENTIAL_META_KEY

credential = sign_intent("read_file", target="files", resource="reports/q3.txt",
                         parent_credential=grant, valid_seconds=60)
result = await session.call_tool(
    "read_file", {"path": "reports/q3.txt"}, meta={CREDENTIAL_META_KEY: credential}
)
```

`grant` is what `vouch delegate` wrote for this agent (`json.load(open("grant.json"))`). Leave `parent_credential=` out when the server trusts your own DID.

Sign a new credential for every call, because each one works once.

- A client that can't set `_meta` passes the credential as the optional `credential` argument instead, as text or as the JSON object itself. `_meta` wins when both are present. So a guarded tool can't have an argument of its own called `credential`.
- The server tells every agent that connects what a call needs: the MCP `instructions` it sends end with a short note naming the target to sign for, the root whose grant counts (from your `trust.roots`), and where the credential goes. Turn it off with `credential_hint=False` (`credentialHint: false` in TypeScript).
- In LangChain and LangGraph, `SignEachCall` (above) does all of this for every tool call.
- For Codex, Claude Code or any other MCP client, `vouch connect https://tools.example.org/mcp` does all of this: it stands between the client and the server and signs each call on the way.
- A client can also ask the `vouch-mcp-signer` server for a credential: its `sign` tool returns one. That server signs only what its own rules allow: `vouch policy init --signer --action read_file` writes the rule for its DID, and when it refuses, the answer's `fix` is the command that allows it. Pass your grant as `parent`, and `amount` for a call that spends.

A refused call returns `{"error": "refused", "reason": ...}`, with one of a fixed set of reasons: `no credential`, `credential not readable`, `resource outside scope`, `credential does not match request`, and so on. The body never ran.

The server logs one line per decision, with a digest of the arguments. For a tool with a `resource=` the line also shows what the call acts on, such as `reports/q3.txt`. On a refused call, the tool name and the resource are the caller's own words, so the line shows a short digest of each instead. The same text always gives the same digest. An issuer your policy names is shown as written.

### Settings

A server reads these settings from the policy file:

| Setting | What it does |
|---|---|
| `target` | The target a credential must carry. Default: the server's name. |
| `trust.issuers`, `trust.keys` | The DIDs whose credentials count, and for `keys` the key each is checked against. |
| `trust.roots`, `trust.acceptDelegates` | DIDs or domains a delegation chain must start at. With roots set, an unlisted issuer is accepted when it holds a chain from a root, within its grant. A credential with no chain is accepted only from a root itself. |
| `checks.chain` | `"auto"` (the default) or `"required"`. |
| `checks.revocation` | `false` skips status-list lookups. Default: on. |
| `credential.maxLifetime` | Longest validity a credential may have. Default 1 hour, never more than 12. |
| `credential.maxGrantLifetime` (new in 5.0.0; not in 4.4.1) | Longest a grant may last, from 1 minute to 400 days. Every grant in a call's chain is checked, and a grant with no end date is refused. Not set by default. |
| `network.replayStore` | `"memory"`, or a `redis://...` address that shares the replay store between replicas. It's checked once at start, and the server refuses to start when it doesn't answer. If the store can't answer during a call, the call is refused with `replay store unavailable`. Needs the `redis` extra. |

Each credential works once. That memory is per process unless you set `network.replayStore` (or `VOUCH_REPLAY_STORE`). So run several replicas with a shared store.

When your rules refuse a call before its credential is checked, the guard still verifies the credential, without using it up.

- A genuine credential gets the rules' own reason (for example `resource outside scope`).
- A credential that doesn't verify gets the ordinary refusal for that failure. So a forged one learns nothing about your rules.

The TypeScript guard does the same.

This is the receiving side. The `vouch-mcp-signer` server issues credentials, and every tool of it that signs checks your rules first (`sign`, `delegate`, `create_session`, `disclose_ai_origin` and `create_authority_state`). It can't stop a client from calling some other tool server, so the check belongs where the work happens.

Working examples:

- `examples/mcp_server/` for the filesystem,
- `examples/mcp_server_sqlite/` for a database, where each call is signed for every argument it takes, and the policy lets the agent read the `public.*` tables and change nothing,
- `examples/mcp_server_ts/` for the TypeScript equivalent.

The same one line works in TypeScript, with `@vouch-protocol-official/mcp-guard` (a thin adapter over the SDK's `Guard`):

```ts
import { McpServer } from '@vouch-protocol-official/mcp-guard';
import { z } from 'zod';
// replaces: import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';

const server = new McpServer({ name: 'files', version: '1.0.0' });

server.registerTool(
  'read_file',
  { inputSchema: { path: z.string() }, resource: '{path}' },
  async ({ path }: { path: string }) => ({ content: [{ type: 'text', text: read(path) }] }),
);
```

It works with both lines of the MCP TypeScript SDK. On `@modelcontextprotocol/sdk` 1.24 and newer, import `McpServer` from `@vouch-protocol-official/mcp-guard`. On `@modelcontextprotocol/server` 2.x, which speaks the 2026-07-28 revision, import it from `@vouch-protocol-official/mcp-guard/server`. Everything else stays the same, and each call, each round included, needs a credential of its own. A tool's defaults are read when you register it, and the tool gets the value that was counted. A default made anew for each call, such as `() => newId()`, is filled in after the check, so `resource` and `amount` can't read it. When you register the tool, the guard reads its schema. That can run any function zod calls to describe the schema (a default, catch or prefault function, a lazy schema, or a getter in an object shape). The SDK may run those functions too whenever it reads the schema, such as when it lists the tool or, on the 2.x SDK over HTTP, before a call. So keep them free of side effects. On the 2.x SDK over HTTP, a tool's `scopeChallenge` runs before the check too, even for an unsigned call or a tool renamed after the server started. What it returns can only end the request, so keep it free of side effects as well. Each round of a tool that asks for more input needs its own credential. On `@modelcontextprotocol/server`, serve it with `serveStdio(() => server)` from `@modelcontextprotocol/server/stdio` to speak the newest revision over stdio. A tool that an extension registers as the server starts is guarded too.

A call under a job card is counted through the core: by default in the card's counter folder on this computer (`~/.vouch/jobs/<store id>`, the one `vouch job` makes and every language shares), or in a store you pass as `jobStore`. It may be signed for its arguments as sent or with the tool's defaults filled in. A call off the card, over a limit, or with a value that only looks like the allowed one is refused in the card's own words, and the tool never runs. A refused call uses no slot and no yes. On Windows the folder must be yours alone too, and a folder others may change is refused with the `icacls` command that fixes it.

For a server built another way, `guardServer(server)` from the same package guards it, and a refusal shows up as `VouchRefusedError`. Say what its tools act on with `guardServer(server, { resource: { read_report: 'reports/{path}' } })`. `amount: 'amount'` works there too, in the tool's config or by tool name. The rules are in both SDKs too, and both are checked against the same shared decision vectors.

## Tools for your editor, your repository and CI

- **VS Code extension** (source in `vscode-vouch/`). It inserts sign and verify
  starter code for Python, TypeScript or Go, runs `vouch init --domain` for you,
  and opens the Vouch Protocol AI Assistant.
- **Browser extension** (Chrome and Edge, source in `browser-extension/`).
  Select text, choose "Sign with Vouch", and others can check who signed it. It
  uses the email of your browser account. The signed text, your email and your
  public key are sent to our service to make a short link.
- **GitHub Action** (`actions/vouch-scan`). Fails a pull request that leaks a
  Vouch Protocol private key. One step:
  `- uses: vouch-protocol/vouch/actions/vouch-scan@main`.
- **GitHub App, the Gatekeeper** (`github-app/`). On each pull request it checks
  who signed the commits against your policy, and looks for leaked keys.
- **Signed git commits.** `vouch git init` sets up signing and adds a line that
  names your agent to each commit. `vouch git verify --strict` checks the last
  commits, and is meant for CI.
- **Who wrote which line.** `vouch attribute` records AI edits, signs a list of
  them for the session, and shows authorship line by line
  (`vouch attribute blame FILE`).
- **Grade a domain.** `vouch grade agent.example.com` grades how a domain
  publishes its agent identity. `--badge grade.svg` writes a badge.
- **Audit export.** `vouch audit export TRAIL --format bigquery --out NAME`
  checks an audit trail's chain, then writes it for a data warehouse.
- **Dangerous mix check.** `vouch trifecta` warns when one agent can read private
  data, read text from strangers, and send data out. Together those let a planted
  instruction steal data.

  ```bash
  vouch trifecta --scopes read_email,browse_web,send_email
  # LETHAL TRIFECTA present. This capability set is dangerous:
  ```

  It exits with 1 when all three are present, so a build can stop on it.
- **HTTP API clients** (`sdks/clients/`). Generated Python and TypeScript clients
  for the media server (`vouch media serve`).
- **Amnesia** (`vouch.integrations.amnesia`). Amnesia is a separate tool that
  decides what code may be pushed. `attest_decision(decision, signer)` signs each
  decision, so there is a record others can check. See
  `docs/integrations/amnesia.md`.

## n8n

`N8NHelper` gives you a ready-to-paste Python Code Node snippet, and can sign a single workflow item.

```python
from vouch.integrations.n8n import N8NHelper

snippet = N8NHelper.get_code_node_snippet()
token = N8NHelper.sign_workflow_item({"order_id": "A-1001"})
```

Set `EXTERNAL_PYTHON_PACKAGES=vouch-protocol` plus `VOUCH_KEY` in the n8n environment, so the Code Node can import and sign. `VOUCH_DID` is optional: without it, the DID comes from the key.

## Hasura

This is a Hasura auth webhook. It verifies an incoming credential and returns Hasura session variables. Install it with `pip install "vouch-protocol[hasura]"`.

How it works:

- `HasuraWebhook` takes the URL of your GraphQL endpoint, and reads the policy file by itself.
- The credential comes in the `Vouch-Credential` header. It names the action `hasura.request` and that URL as its resource.
- The credential stays in the header: Hasura passes nothing else on that could carry it. Hasura takes 1 MB of headers, so only a proxy in front of it may need a higher limit (nginx: `large_client_header_buffers 4 64k;`).
- With `HASURA_GRAPHQL_AUTH_HOOK_MODE=POST` Hasura sends the client's headers in a JSON body, so the webhook server's own header limit does not matter. The app from `create_webhook_app` takes `GET` and `POST` (`POST` is new in 5.1.0).
- The webhook then maps the verified issuer to a Hasura role.
- Who may call is in the policy file, as for any guard.
- To refuse a revoked DID, pass your own guard with a revocation registry: `HasuraWebhook(Guard(revocation_registry=registry), ...)`.

```python
from vouch.guard.hasura import HasuraWebhook, RoleMapping

webhook = HasuraWebhook(                     # reads vouch-policy.json
    resource="https://api.acme.com/v1/graphql",
    roles=RoleMapping(
        org_roles={"acme.com": "acme_admin"},                         # this exact DID
        org_prefix_roles={"did:web:acme.com:agents:": "acme_agent"},  # every DID under it
    ),
)
ok, session_vars = webhook.authenticate(request.headers)
```

Role mapping:

- `org_roles` names exact DIDs. A bare domain such as `acme.com` stands for the one DID `did:web:acme.com`, and never covers other paths or subdomains of that host.
- To give a role to every DID under a prefix, list the prefix in `org_prefix_roles`.
- `did_roles` maps one exact DID.
- An issuer acting through a delegation chain gets `delegated_role`.

Success returns `(True, session variables)`, and a refusal `(False, {"error": reason})`.

`create_webhook_app(guard, resource=...)` serves it as a small Flask app (`/auth`, `/health`). Point Hasura's `authorization_webhook` at the `/auth` endpoint.

Each credential works once per process. So with several workers, share one replay store through the policy's `network.replayStore`.

## Streamlit

UI components that show a verification seal or a detailed card.

```python
from vouch.integrations.streamlit.seal import vouch_seal_component, vouch_verification_card

vouch_seal_component(is_verified=True, agent_name="Finance Bot")
vouch_verification_card(agent_name="Finance Bot", agent_did="did:web:agent.example.com",
                        is_verified=True, reputation_score=82)
```

## Model Context Protocol (MCP) signer

Vouch Protocol ships a standalone MCP server (stdio) for Claude Desktop, Cursor, and other MCP clients. It lets an AI assistant sign and check credentials through tools.

Install it with `pip install vouch-mcp-signer` (the same as `pip install "vouch-protocol[mcp-signer]"`), and run it with the agent identity in the environment:

```bash
export VOUCH_KEY=~/.vouch/keyfiles/agent.json
export VOUCH_DID='did:web:agent.example.com'
vouch-mcp-signer --policy vouch-policy.json
```

To add it to Codex or Claude Code, run `vouch policy init --signer --action read`. It writes the policy and prints the `codex mcp add` line and the `claude mcp add` line, ready to copy.

To work under a grant, set `VOUCH_GRANT=grant.json` where the server runs. It then signs nothing that grant doesn't cover. A `parent` in a tool call is then refused, so a model can't name a wider grant.

`vouch mcp-signer` starts the same server. Its flags are `--policy`, `--allow-caller-time`, `--traceback`, and `--aat-chain`, `--aat-holder-key` and `--aat-root-key` for taking authority from an AAT delegation chain.

The server offers the full Vouch Protocol trust surface as MCP tools:

- issue and verify credentials (`sign`, `verify`),
- identity, sessions, and revocation (`get_identity`, `create_session`, `check_revocation`),
- key hygiene and DID inspection (`scan`, `decode_did`),
- delegated authority and the rule check (`delegate`, `check_action`),
- trust over time and AI-origin disclosure (`check_trust`, `disclose_ai_origin`),
- reputation and authorship attribution (`reputation`, `attribute`),
- offline and disconnected-edge decisions (`evaluate_freshness`, `verify_disconnected_edge`).

The server exposes 25 tools in all, including `check_action_aat`, `job_status` and four `robot_*` checks (`robot_check_action`, `robot_check_conformance`, `robot_verify_conformance_attestation`, `robot_verify_credential`).

Under a job card (the one grant an owner signs for a whole job with `vouch job`), give `sign` the tool call's `arguments` as a JSON object, the ones the tool will run with, and leave `resource` out. The credential then names the call by the hash of those arguments. A call the card does not allow is refused before anything is signed, in the card's own words, with its `code` and `help`. `job_status` shows the card's counts, its helpers and the calls waiting for the owner's yes, in plain words. Saying yes and stopping the job stay with the owner (`vouch job approve N`, `vouch revoke`), because this server never holds the owner's key.

Every tool that signs (`sign`, `delegate`, `create_session`, `disclose_ai_origin`, `create_authority_state`) checks the policy's `rules` first, using the rule for the server's own DID. So that DID needs an entry in your policy (or `signing.allowAnyAction`).

- A `"*"` rule is for the callers `trust` accepts. It lets this server sign when its own DID is one of them, or when it signs under a grant that starts at a root in `trust.roots`. Give the grant to `sign` or `delegate` as `parent`.
- This server has to be able to check every signature in that grant. A did:key grant always checks. For a did:web company, put its key in `trust.keys`.
- `delegate` works once the policy sets `signing.allowGrants`. It hands authority only to a DID your rules name, and only for what they allow it. `max_spend` caps what one action under the grant may spend.
- When the rules are what stands in the way, the refusal comes with a `fix`: the command that allows that action on that target, for that resource and everything under it. If the resource is a call's arguments, it allows any arguments or resource. The text says which.
- `vouch policy init ~/.vouch/policy.json --signer --action read,send_email` writes the rule for this machine's own DID, in the file this server reads by itself.
- An intent your rules forbid never becomes a credential. The caller gets a structured refusal instead.
- Nothing it signs lasts longer than `signing.maxValidity` (default 1 hour).

How `verify` behaves:

- It answers `UNTRUSTED ISSUER` for any issuer outside the policy's `trust.issuers`, `trust.keys` and `trust.roots` and the server's own DID, however valid the signature.
- It takes `expected_action`, `expected_target` and `expected_resource`, so a credential for some other intent is refused.
- A delegation grant is checked as a grant. The answer names its delegatee. With any `expected_*` argument a grant is rejected, because the delegatee signs its own credential for each call.
- A credential verifies once per server.

To run it over HTTP:

- Set `VOUCH_MCP_TRANSPORT=http`.
- It binds to `127.0.0.1` unless you set `VOUCH_MCP_HOST`, and its port is `VOUCH_MCP_PORT`.
- The HTTP transport has no authentication of its own, so the server logs a warning when the host isn't a loopback address.
- Behind any other address, put an authenticating proxy in front. The proxy decides who may ask the server to sign.

Where `verify` gets the issuer's key: from the issuer.

- A `did:key` carries its own.
- A trusted `did:web` issuer's key comes from its DID document.
- A credential issued under the server's own DID is checked with the server's key.
- A `public_key` you pass counts only for a `did:key` issuer that encodes exactly that key. Otherwise it's ignored, and the answer says so.
- `trusted_issuers` can only narrow the trusted set, never add to it.
- A credential that names no issuer DID is answered as malformed.
- `check_intent_freshness` follows the same rule for `public_key`.
- `verify_authority_state` and `verify_disconnected_edge` check under the key you give, and say so when that key wasn't checked against the issuer.

Limits on other tools:

- `create_session` needs a `decay_lambda` above 0 and at most 1 (per second), and an `initial_trust` from 0 to 1.
- `create_authority_state` takes an `authority_epoch` from 0 to 2**53 - 1. It must be greater than the last one the server published for that subject, and at most `freshness.authorityEpochMaxStep` more (default 1).
  - The rules check the resource `<subject DID>/<status>`. For example, `did:web:example.com/*` for every status, or `did:web:example.com/suspended` for suspending only.
  - The server keeps the last epoch across restarts in `$VOUCH_DIR/mcp` (`~/.vouch/mcp` by default).
- `delegate` needs rules that give the delegatee the same action and target, and a rule ending in `**` for the resource and everything under it (`resource/*` isn't enough).

`check_revocation` looks up status lists only for a credential, or a grant chain, that starts at an issuer the server trusts (the policy's trust section, or the server itself). Then it reads the list of every grant in it, 32 lists at most, and only from the hosts in the policy's `network.fetchHosts` when that names any.

1. It verifies the credential.
2. Then it verifies the status list its issuer signed.
3. It answers `ACTIVE`, `REVOKED`, `SUSPENDED`, `UNAVAILABLE`, `UNTRUSTED ISSUER` or `INVALID`. Anything it can't check is `UNAVAILABLE`, never `ACTIVE`.

`check_intent_freshness` verifies a reasoned action's signature, then whether its escrow-witnessed seal is fresh enough for the action's tier.

## Watching a job's family: `vouch job watch`

A job card is one signed permission an owner gives an AI agent for a job. The agent can make helpers (each with its own DID, its identity name) and replicas (copies of itself), and they all share the card's limits. When the calls are counted at one vitals service (`vouch vitals --counter`), the owner can watch the family live. New in 5.0.0.

```bash
vouch job watch card.json --vitals http://127.0.0.1:8088 --vitals-did VITALS_DID
```

It prints the tree in the terminal: who made whom, what each may do, what each has used on each limited line, its refusals, and whether it is running, quiet (no call for a while, 60 seconds by default), paused or stopped. In a terminal it is in colour and redraws in place. Piped, it prints one line for each change. `--once` prints the family once and stops. The default `--vitals` is `http://127.0.0.1:8088`. `VITALS_DID` is the did:key `vouch vitals` prints when it starts. The answers must come from it. Fast growth, such as 40 helpers in 10 seconds, is shown as information and blocks nothing.

It also prints a link to a live page that the vitals service serves at `/family/view`, on that computer only. The link carries a one-time code after `#`, a part the browser never sends to a server. The code works once, within 2 minutes. The page trades it for a view token that it keeps only in its memory. No key or token goes in the address.

Every answer and every change in the stream is signed by the vitals service: its DID, its store, and a digest of the very read it answers. `vouch job watch` checks each one against the vitals DID from the card or `--vitals-did`. If anything does not check out, such as another program answering at that address, it prints NOT confirmed in red and shows none of that family. The page checks each change the same way against the DID in its link, and shows NOT confirmed instead of the family.

The code works only for the first browser that uses it. That browser gets a cookie no script can read, and the view token works only with it. If anyone tries the code again, it is refused, and `vouch job watch` says so. If it says the page was opened and your browser shows nothing, someone else on that computer opened it first: run the command again.

The vitals service also signs each line of the family record it keeps on disk, and the job counter's folder keeps a copy of each record's head. So a restart never reads a record that was changed, cut short or put back: it sets that record aside, and the view of that card starts again and says so.

Both are read-only. To stop the job, run `vouch revoke card.json --vitals http://127.0.0.1:8088 --vitals-did VITALS_DID`. To say yes to request N, run `vouch job approve N --vitals http://127.0.0.1:8088 --card card.json --vitals-did VITALS_DID`.

Only the card's owner can read the family. Each read is signed with the owner's key for that one read and used once, so a copied read is refused.

From Python: `from vouch.job.family import family_as, family_events_as, family_code_as, view_link`, with a store from `VitalsJobStore.of(url, card)`.

Demo, from a copy of the repo with `pip install "vouch-protocol[vitals]"`: `python examples/swarm_family_live.py` starts a vitals service on this computer, prints the page link and grows a swarm (a lead, 20 helpers, helpers of helpers, 2 replicas, a quiet helper, a burst to 100) while the terminal says what each agent does. Enter stops the whole job at the end.

What the view counts: it is what the counter saw. A member is counted from its first call under the card. Each member's "used" is the slots it took on a line, and the family totals are the counter's own. An agent the owner paused shows as paused, and so does every helper it made. An agent the vitals service paused by its rule, after three tries, shows as paused alone: its helpers keep working. A vitals service with a data folder keeps the family record across a restart.

Limits:

- An agent that never calls under the card does not show.
- The page needs a browser on the same computer as the vitals service. From elsewhere, use `vouch job watch`.

## Models, media, transports and agent cards

Each of these checks something specific. For each one, here's whom you trust and what the verifier looks at.

- **Model files** (`vouch.integrations.safetensors`, `vouch.integrations.mlflow`).
  - The credential is bound to a SHA-256 over the whole artifact. For safetensors, that's the whole file except the credential itself (header, tensor names, dtypes, shapes, offsets and the weights). For MLflow, it's the whole file tree.
  - Changing a weight, renaming a tensor or adding a file breaks verification.
  - Verifying needs a key to trust: `expected_issuer=`, `public_key=` or `trusted_root=`. With none of them, the model doesn't verify.
  - Files signed by the first versions (tensor bytes only) are refused, with a reason that asks you to sign them again.
- **C2PA media** (C2PA is the standard for content credentials in images, video and audio).
  - A C2PA manifest counts as valid only when its own validation state is Valid or Trusted and it reports no failures.
  - A name or DID written into a manifest isn't an identity. Identity comes from a Vouch Protocol credential bound to the manifest.
  - A version 2 identity (`identity_version: 2`) covers the DID, name, email, tier, dates, what the image shows, the signing certificate, the title and the claim generator. So an identity copied into another manifest reads as unverified.
  - The result lists `unverified_fields` (version 2 leaves only the signing time uncovered).
  - Only manifests embedded in the file are read, and nothing is fetched.
  - Audio signing needs a certificate chain and an Ed25519 key. `AudioVerifier` reads the embedded manifest and reports `signer_did` only when a credential ties the identity to the manifest.
- **Native media signatures** (`vouch media sign`).
  - The signer's key is checked against the DID the record names, and every field the verifier shows is signed.
  - The record has two signatures, Ed25519 and ML-DSA, and a check needs both. For a `did:key` signer, give the second key: `vouch media verify IMAGE --mldsa-key DID=KEY`. Add `--no-require-post-quantum` to read a record made with an older version.
  - Record version 3.2 is current: it covers the whole file.
  - Versions 3.1 and 3.0 still verify, with a warning. `vouch media verify IMAGE --min-version 3.2` accepts only records that cover the whole file.
- **The media server** (`vouch media serve`, from `vouch.servers.media`).
  - It listens on `127.0.0.1:21001` by default, set with `VOUCH_MEDIA_HOST` and `VOUCH_MEDIA_PORT` (or `--host` and `--port`).
  - Every request except the health checks sends `Authorization: Bearer <token>`. The token is `VOUCH_MEDIA_TOKEN`, or the one the server keeps in `$VOUCH_DIR/media-token`, which also limits it to this machine. Another address needs a token.
  - It signs with the key `VOUCH_KEY` names. The policy file's `network.allowedOrigins` and `network.allowedHosts` say which web origins and host names it serves.
  - Pass `--trust-anchors` the PEM file of the C2PA trust list (a PEM file with text around the certificates is accepted), and `--max-body-bytes` to cap a request.
- **The signing sidecar**.
  - The one Go sidecar (port 8877) is what the SDK clients talk to.
  - A browser origin must be listed in the policy's `network.allowedOrigins` (which accepts `chrome-extension://...` and `moz-extension://...` origins besides http and https). Then every call carries a token.
  - With `signing.consent` set to `first-use` or `always`, the sidecar asks the person at the machine before it signs. A first-use approval covers one kind of request (credentials or grants). `POST /sign/content` signs text for a web page or a browser extension and asks every time.
- **The browser extension**.
  - It signs with its own key, kept in your browser. It does not use the sidecar.
  - A signer you haven't trusted shows as "Not verified", with a "Trust this key" button.
  - Trusting a key takes an explicit click and a confirmation.
  - A later block signed by a different key for the same email shows "Identity Changed!".
- **A2A agent cards** (`vouch.guard.a2a`).
  - `check_agent_card(guard, card)` needs the issuer to be in `trust.issuers` or `trust.keys`. Otherwise the card verifies only when its issuer is the `did:web` of the same host as the card's https url.
  - The same goes for every address in the card: its `url`, each entry of `supportedInterfaces` and `additionalInterfaces`, and the addresses in members A2A does not define. There, an address is text that starts as one does (such as `https://` or `wss://`), a host and a port such as `agents.acme.com:443`, and any text in a member whose name ends in `url`, `uri` or `endpoint`. The provider's website, the documents, the icon and the login service may be on any host, when each is in the member A2A gives it, with that exact name. So an address in `provider.url` may be on any host, and one in `Provider.url` may not.
  - Under a grant from one of `trust.roots`, the grant's `target` lists every address of the card (one text, or a list).
  - Each address is a plain https address. A card for your own computer may use `http://localhost:4000`, and `localhost:4001` for gRPC. A gRPC interface (`protocolBinding` is `GRPC`) may give a host and a port, such as `agents.acme.com:443` (new in 5.1.0). An interface's `tenant` is one plain name, such as `t1`; `acme/billing` is refused, whoever signed the card.
  - A `did:web` with no path speaks for every path on its host. One with a path speaks only for addresses under that path.
  - `sign_agent_card` checks the same before it signs, and its error says which address to change. It also needs the card's url spelled as A2A spells it: `url`, or the `url` of the first entry of `supportedInterfaces`.
  - The credential carries a digest of the whole card, so a credential lifted onto another card is refused.
  - `vouch.integrations.a2a` binds a card to a Vouch Protocol identity.
- **A2A extension** (new in 5.1.0, in every language).
  - A2A lets a card list extensions, and each one keeps its own data in its `params`. List `https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md` once in the card's `capabilities.extensions`. `sign_agent_card` then puts the credential in that entry's `params.vouchCredential`, and a check reads it only there. In code the address is `A2A_EXTENSION_URI` from `vouch.integrations.a2a`.
  - A check refuses a card that lists the extension twice, one with a second credential at the top, and one that lists it and has no credential in it.
  - A card that does not list it is signed and checked as in 5.0.0, with `vouchCredential` at the top.
  - Such a card can also carry A2A's own `signatures`. Sign with Vouch Protocol first, then with your A2A library. The check does not verify `signatures`, and someone can add or remove them without breaking the credential. If you rely on them, verify them with your A2A library.
  - Sign the card exactly as you will serve it. An A2A library may add members or leave some out, and then the card is another card. In Python, give `sign_agent_card(agent, card)` the `AgentCard` of A2A's own library (`a2a-sdk`), and serve the JSON it returns. The card has to list the extension. A card that the library would serve in another way is refused. In TypeScript, `agent.signAgentCard(card)` takes the `AgentCard` of `@a2a-js/sdk`, and its server takes what comes back.
  - Check the card as you received it. In Python, `check_agent_card(guard, response.text)` takes the text; TypeScript takes the text too. The other languages always do.
  - The credential lasts 30 days when you do not say how long, which is the most a guard takes by default. `sign_agent_card(agent, card, valid_seconds=86400)` makes it one day. A card you replaced still passes until its credential ends, so choose a shorter time when your addresses change often.
  - A number above 2^53 - 1 in the card is refused, because not every program reads it the same. Write it as text.
  - A signed call goes in an A2A message at `metadata[A2A_EXTENSION_URI]`, as `sign_call` returns it. The receiver gives it to `guard.check_call`. The message's `taskId`, `contextId` and `messageId` are not signed. Only the call's own arguments count, and each credential works once. To tie a call to one task, make the task's id one of its arguments.
  - Every language signs a card and checks one (new in 5.1.0; before, only Python signed). In Python it is `sign_agent_card(agent, card)`. Elsewhere it is a method of the agent: `agent.signAgentCard(card)` in TypeScript, Java and Swift, `agent.SignAgentCard` in Go and .NET, `agent.sign_agent_card` in Rust and C++. Rust, C++, .NET, Java and Swift take the card as JSON text and give text back.
  - The guide, with an example to run, is [the A2A extension](https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md).
- **AAT chains**.
  - `verify_chain_file(path, expected_root=...)` takes the root key from your own configuration. A chain file's own root key is never the anchor.
  - The MCP signer reads it from `--aat-root-key`.
- **Transports** (`vouch.profiles.transport`).
  - Outbound requests go to the address that was checked. So a name that resolves differently a second time can't redirect them.
  - A rendezvous keeps a record only when its sequence number is newer than the one it holds for that DID, and caps a record's lifetime at 24 hours.
  - The rendezvous client refuses a record for another facet, a record with no sequence number, and one older than the newest it has accepted.
  - The server limits how fast one source can add new records (answering 429), reads at most 16 KiB per record (413 beyond that) and holds at most 100,000 records (503 for a new one when full).
  - An envelope's `content_digest` is an unkeyed hash that catches accidental corruption. The proof inside the payload is what authenticates it.
- **Claude Code attribution** (`vouch attribute`).
  - The hooks sign each edit with an AI-session key kept in `~/.vouch/attribution-keys/`.
  - `vouch attribute verify --ai-key did:key:...` pins the AI key you expect.

## Spend, targets and resources in the wrappers

- `amount=` signs what each call spends (`intent.amount`). It's on `vouch.signed`, `vouch.sign_tools`, the LangChain, LangGraph, CrewAI and AutoGen wrappers, the OpenAI wrappers, the Google ADK `VouchIntegrator` and `SignEachCall`. Under a grant with `policy.maxSpend`, a call must state its amount, and a call over the cap doesn't run.
- OpenAI: `signed_tool` and `sign_tools` take `target` and `resource` as a string, a template filled from the call's arguments (such as `calendar:{user}/{day}`) or a function. Under a grant, the target defaults to the granted target. A `FunctionTool` call that can't be signed answers the model with the refusal.
- Google ADK: `VouchIntegrator` takes `parent_credential`, `resource`, `target`, `amount` and `valid_seconds`. It doesn't run a tool unsigned on its own: a call that can't be signed raises `SigningRefusedError`. Cloud Logging is off unless you pass `enable_cloud_logging=True`.
- TypeScript: `signAiSdkTools` for the Vercel AI SDK and `signMastraTools` for Mastra (see the TypeScript SDK reference).
- Agent Framework, Pydantic AI, Strands, LlamaIndex and the Claude Agent SDK take `amount=`, `parent_credential=`, `target=` and `resource=` the same way, and don't run a tool unsigned on their own.

## Goose

Block's Goose loads its tools from MCP servers. Vouch Protocol ships one (`vouch-mcp-signer`), so register it as a Goose extension:

```bash
pip install "vouch-protocol[goose]"
python -c "from vouch.integrations.goose import install; print(install())"   # writes the extension into ~/.config/goose/config.yaml
```

## Browser and mobile

For signing from a web app with a person approving each step, use the TypeScript SDK (`npm install @vouch-protocol-official/sdk`). The user's key stays on the device, and the user approves each signature.

## When to integrate Vouch Protocol

A practical checklist:

- The action has real-world consequences (money, health, legal, safety)? Integrate.
- The action is irreversible or hard to reverse? Integrate.
- Audit or compliance asks "who authorized this?" Integrate.
- The action is in a regulated sector (healthcare, finance, government)? Integrate.
- The action is purely informational (search, summarize)? Optional, sometimes worth it for the audit trail alone.
- The action is internal and trusted? Often skip Vouch Protocol and save the latency.

The cost is small: single-digit milliseconds for signing, about 3 ms for the post-quantum profile. The audit trail is worth a lot.

## Tool-call governor profile

The governor is in every language since 5.0.0 (`compileTask`, `TaskGrantGuard`, `IssuingEpochs`). The examples below are Python.

A governor sits between an agent and its tools. It reads the owner's request, gives the agent short grants for this one task, and the tools check every call against them.

Example: the owner asks to email one report to Ana. The agent gets a grant to call `send_email` once, to that address. A call to another address is refused.

Install it with `pip install "vouch-protocol[governor]"` and use `vouch.profiles.governor`. The full guide is `docs/integrations/tool-governor.md`. It is in the Python SDK only.

## Signing a signed tool again

Signing a signed function again changes the settings you give and keeps every other one. So a grant, a signer or a spending cap on a tool stays.

## A LangGraph agent with an MCP server

A full working example is in `examples/langgraph_mcp`.

## Call a guarded tool in one line

```python
result = await agent.call(session, "read_customer", id=1, target="crm")
```

```typescript
const result = await agent.call(client, 'read_customer', { id: 1 }, { target: 'crm' });
```

`call` reads what the server says to sign for the tool, signs just that with a new credential, and sends it. `session` is an MCP `ClientSession`, or on MCP 2.x a `Client`. TypeScript also has `callMcpTool(agent, client, tool, args, options)`. With a grant you can leave out the target. If the server does not say clearly what to sign, or the call does not fit, or the grant does not cover it, nothing is sent and you get `CallNotSent`, which says what to fix. It works with MCP 1.x and 2.x. New in 5.0.0, in every language.

Names: Python and TypeScript `agent.call`, Go `AgentIdentity.Call`, Rust `sdk::AgentIdentity::call`, C++ `vouch::AgentIdentity::call`, .NET `AgentIdentity.CallAsync`, Java and Swift `AgentIdentity.call`.

## What a guarded server says to sign

Each guarded tool says it in its `_meta` under `com.vouch-protocol/intent`: a resource template, or `{"arguments": "all"}` when all the arguments are signed. The Python and TypeScript guards say it the same way. A tool whose `resource` or `amount` is a function says nothing, because only the server knows the function, and `call` does not send to it.

## Rules in code

```python
from vouch import AgentIdentity
from vouch.policy import Rules

owner, agent = AgentIdentity(persist=False), AgentIdentity(persist=False)
rules = Rules(target="crm", roots=[owner.did]).allow("read_customer", resource="customers/**")
rules = rules.trust_key(owner).trust_key(agent)   # both keys of each did:key signer
```

```typescript
const rules = new Rules({ target: 'crm', trustedRoot: [owner.did] })
  .allow('read_customer', { resource: 'customers/**' })
  // Both keys of each did:key signer, for the owner and for the agent.
  .trustKey(owner.did, owner.did.replace('did:key:', ''), owner.signer.publicKeyMLDSAMultikey())
  .trustKey(agent.did, agent.did.replace('did:key:', ''), agent.signer.publicKeyMLDSAMultikey());
```

`Rules` writes the same rules as `vouch-policy.json` and is checked the same way. A mistake gives the same message. `Rules()` on its own allows nothing. Use it wherever a policy goes: `Guard(rules)`, `FastMCP(policy=rules)`, the MCP signer and `vouch.verify(..., policy=rules)`. Names: Go `policy.NewRules()`, Rust `sdk::Rules`, C++ `vouch::Rules`, .NET, Java and Swift `Rules`. New in 5.0.0, in every language.

## `vouch trust` and `vouch untrust`

They change the policy in use: the one `VOUCH_POLICY` names, then `./vouch-policy.json`, then your own in `~/.vouch`. `--policy FILE` names one somewhere else.

- They change only the lines they must, in JSON and YAML. Your comments, layout, owner and mode stay.
- They print the file they changed and say that a running server needs a restart.
- When the change also decides who else may call, the command says who and waits for `--yes`.
- `vouch untrust` takes a name out everywhere the file has it: `roots`, `issuers` and `keys`.
- A web address you paste, such as `https://yourcompany.com/`, is read as the domain.
