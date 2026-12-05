# Framework Integrations Reference

Vouch Protocol is framework-agnostic, and adoption is one line. You wrap your
existing tools once, and every tool call the agent makes is signed in Python
before it runs. There is nothing for the model to remember and no prompt to
write.

## Install

Each framework has an extra of the same name, so you install only what you use:

```bash
pip install "vouch-protocol[langchain]"
```

The extras are `langchain`, `langgraph`, `crewai`, `autogen`, `openai`, `a2a`,
`goose`, `mlflow`, `safetensors`, `n8n`, `adk`, `vertex`, `streamlit`,
`agent-framework`, `pydantic-ai`, `strands`, `llama-index`,
`claude-agent-sdk`, and `all` for everything. The receiving-side adapters have extras too: `mcp`, `fastapi`
and `hasura`. The framework code is under `vouch/integrations/`, and the
imports are `from vouch.integrations.<name> import ...`.

## Identity is resolved automatically

Set identity up once with `vouch init` (it saves to the keystore at
`~/.vouch/keys`), or export two environment variables:

```
VOUCH_KEY   # the agent's private key: a key file path, keyring:<did>, kms:..., or the key itself
VOUCH_DID   # the agent's DID (e.g. did:web:agent.example.com)
```

`vouch init --env` prints both lines to paste into your shell. `vouch init --yes`
provisions and saves an identity without prompting. After that, the signing
layer resolves the identity for you (an explicit signer, then `VOUCH_KEY` and
`VOUCH_DID`, then the keystore), so agent code needs no key plumbing.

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

`sign_tools` and `@signed` work everywhere. `autosign()` is available where the
framework exposes a global tool decorator to patch (CrewAI, LangChain, AutoGPT,
AutoGen). The signed credential for the most recent call is available via
`vouch.current_credential()`, and a tool can opt in to seeing its own credential
by declaring a `vouch_credential` keyword.

`sign_tools` signs sync and async tools alike, and an `async def` tool stays
async. Each call is signed under the tool's own name, for its own arguments,
whether they arrive by position or by keyword. Pass `on_signed=` (a function of
one argument) to receive each credential as it is signed. LangChain and
LangGraph run each tool in a copy of the caller's context, so
`current_credential()` works inside the tool body. For a tool signed by
`sign_tools` (or `autosign()`) it also holds the credential right after
`tool.invoke(...)` or `await tool.ainvoke(...)`. Inside an agent or a graph the
framework calls the tools itself, so use `on_signed` to collect credentials
there. `SigningRefusedError` can be imported from `vouch.autosign` and from every
framework module.

Signing needs an identity. With no identity, the call runs unsigned with a
warning, so a missing identity never stops the agent. Run `vouch init` to create
one.

With `parent=grant`, a call outside the grant is not run. It raises
`SigningRefusedError`, and each call is signed for its own arguments, never for
the whole grant. Name what a call acts on with a template such as
`resource="invoices/{invoice_id}"`. Without a `resource=`, `sign_tools(parent=...)`
raises `SigningRefusedError`, because the call's resource then defaults to its
first argument, which does not sit under the grant's resource.

Inside `create_agent`, a refused call raises `SigningRefusedError` out of
`agent.invoke` and `agent.ainvoke`. It is not handed back to the model as a tool
error, so catch it around the invoke call.

Install the SDK with `pip install vouch-protocol`. If you used the earlier
packages named `vouch-langchain`, `vouch-langgraph`, `vouch-crewai`,
`vouch-openai`, `vouch-a2a`, `vouch-goose`, `vouch-mlflow` or
`vouch-safetensors`, install the extra of the same name instead. The function
that wrapped tools, `protect`, is `sign_tools` in every framework module.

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

Call `autosign()` before any module runs `from langchain_core.tools import
tool`. If a module imported `tool` first, `autosign()` warns and names it: wrap
those tools with `sign_tools([...])` instead.

Tools you load from an MCP server with `langchain-mcp-adapters` send the
credential in the MCP request's `_meta`, where a Vouch Protocol protected server
reads it. The model never sees it:

```python
from langchain_mcp_adapters.tools import load_mcp_tools
from vouch.integrations.langchain import SignEachCall

signing = SignEachCall(session, target="files", resource="{path}")
tools = await load_mcp_tools(session, tool_interceptors=[signing])
```

`target=` is required. It is the target the server checks calls against, which
is the `target` in its policy file (the server's name by default). It is never
read from the server. `resource` is a template filled from each call's
arguments, and it has to match what the server's own `resource=` returns for the
call, because a server's `resource=` function is not published. A server that
publishes a fixed resource for a tool is refused: pass `resource=` to say what
the call acts on. With no `resource=`, the credential covers the call's exact
arguments, which is what a protected server expects by default.

Use one `SignEachCall` per server, and put it last in `tool_interceptors`. It
refuses a call that `langchain-mcp-adapters` would send to a different server,
and it refuses every call when it cannot see where the adapter would send one.
It needs `langchain-mcp-adapters>=0.3,<0.4`.

With `MultiServerMCPClient`, hand it the same connections. Each call is signed
for its server's name in that dictionary:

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

`create_agent` (from `langchain.agents`) replaces the deprecated
`create_react_agent`. `SignEachCall` works in LangGraph the same way as in
LangChain.

## AutoGen

AutoGen has no global tool decorator, but it registers tools through a
module-level call, so `autosign()` patches that.

```python
import vouch.integrations.autogen as va
from vouch.integrations.autogen import sign_tools

# Wrap plain tool functions.
tools = sign_tools([execute_trade])

# Or sign every tool registered via autogen.register_function.
va.autosign()
```

## AutoGPT

```python
import vouch.integrations.autogpt as vg
from vouch.integrations.autogpt import sign_tools

tools = sign_tools([execute_trade])

# Or sign every @command framework-wide.
vg.autosign()  # patches autogpt.command_decorator.command
```

## OpenAI

`vouch.integrations.openai` signs the tool (function) calls an OpenAI agent
makes, so each action carries a verifiable identity. It works with the OpenAI
Python SDK function calling (Chat Completions and the Responses API) and with the
OpenAI Agents SDK, because all of them dispatch to Python tool callables and
expose a tool call as a name plus JSON arguments.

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
from vouch import Guard, load_policy
from vouch.guard.openai import check_tool_call

guard = Guard(load_policy())
decision = check_tool_call(guard, call, credential)
if not decision.allowed:
    print(decision.reason)
```

With the OpenAI Agents SDK, sign the function and then make the tool:
`function_tool(signed_tool(fn))`. `sign_tools([...])` also takes a `FunctionTool`
you already made: it signs the model's JSON arguments under the tool's name, and
raises `TypeError` for anything it cannot sign.

`check_tool_call` decides from the policy file: who may call is in `trust`, and
what each caller may do is in `rules`. `sign_tool_call` signs for the target
`openai:tool` unless you pass `target=`, so that is the `target` in the policy
that checks it. A guard accepts each credential once.

Identity is resolved automatically (an explicit signer, then `VOUCH_KEY` and
`VOUCH_DID`, then the keystore), so agent code needs no key plumbing.

## Google Vertex AI and Agent Builder

Vertex tools are plain functions, so `sign_tools([...])` is the one-line path.

```python
from vouch.integrations.vertex_ai import sign_tools    # or vouch.integrations.google
tools = sign_tools([submit_claim, read_records])
```

## Google Agent Development Kit (ADK)

ADK has a richer sidecar that signs every call, applies a risk policy, and emits
an audit log. Use `protect_tools(...)` for the quick path, or `VouchIntegrator`
with a custom `RiskPolicy`.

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

Five more Python frameworks have a wrapper, and Mastra has one in TypeScript.
Each wrapper signs every tool call in code, before the tool runs.

| Framework | Install | Import from | Entry points |
|---|---|---|---|
| Microsoft Agent Framework | `pip install "vouch-protocol[agent-framework]"` | `vouch.integrations.agent_framework` | `sign_tools`, `signing_middleware` |
| Pydantic AI | `pip install "vouch-protocol[pydantic-ai]"` | `vouch.integrations.pydantic_ai` | `sign_tools`, `sign_toolset` |
| AWS Strands Agents | `pip install "vouch-protocol[strands]"` | `vouch.integrations.strands` | `sign_tools`, `signing_middleware` |
| LlamaIndex | `pip install "vouch-protocol[llama-index]"` | `vouch.integrations.llama_index` | `sign_tools` |
| Claude Agent SDK | `pip install "vouch-protocol[claude-agent-sdk]"` | `vouch.integrations.claude_agent_sdk` | `sign_tools`, `signing_hook` |
| Mastra (TypeScript) | `npm install @vouch-protocol-official/sdk @mastra/core` | `@vouch-protocol-official/sdk` | `signMastraTools` |

Pydantic AI, LlamaIndex and the Agent Framework need Python 3.11 or later.
Strands and the Claude Agent SDK need Python 3.10 or later. On an older Python
the extra installs nothing.

What every one of them does on a call:

1. Signs the call as a Vouch Protocol credential. The action is the tool's name. The
   target is the one you give, else the granted target, else
   `<framework>:tool` (for example `strands:tool`, `mastra:tool`). The
   resource is the one you give, else the JCS form of the call's arguments,
   which is what a guard compares by default.
2. Under a grant (`parent=`), signs the call as a link of the grant's chain,
   so the grant can only narrow what the agent may do.
3. If the call cannot be signed, the tool does not run. The model gets the
   refusal as the tool's answer, starting with
   `Refused by Vouch Protocol, so the tool did not run:`. Pass
   `on_refused="raise"` (TypeScript: `onRefused: 'throw'`) to raise
   `SigningRefusedError` instead.

These wrappers never run a tool unsigned. With no identity (no `vouch init`,
no `VOUCH_KEY`, no `signer=`), every call is refused. A call is also refused
when it reaches outside the grant, spends more than the grant's `maxSpend`
(or does not say what it spends under a grant that caps spend), or the grant
has expired. Anything a wrapper does not know how to sign is refused with
`TypeError` when you wrap it.

Every wrapper takes the same options: `signer`, `parent`, `action` (a name, or
a function of the tool's name), `target` and `resource` (a string, a template
such as `"calendar:{user}/{day}"` filled from the arguments, or a function),
`amount` (the argument that holds what a call spends), `valid_seconds`,
`on_signed` (if it raises, the call is refused) and `on_refused`. The tool body
reads its credential with `vouch.current_credential()`.

```python
import vouch
from vouch.integrations.strands import sign_tools

grant = vouch.delegate(action="read_day", target="calendar",
                       resource="calendar:alice", to=agent_did, signer=person)
tools = sign_tools([read_day], parent=grant, resource="calendar:{user}/{day}")
```

Framework notes:

- **Agent Framework**: `sign_tools` copies each `FunctionTool` (or plain
  function) and signs the arguments the framework validated.
  `signing_middleware(...)` is function middleware that signs every call,
  MCP tools (`MCPStdioTool`, `MCPStreamableHTTPTool`) included.
- **Pydantic AI**: `sign_tools([...])` makes a signed toolset from functions;
  `sign_toolset(toolset)` wraps any toolset, an MCP server included. Tools
  registered with `@agent.tool` are not wrapped: pass them through
  `sign_tools` instead.
- **Strands**: `sign_tools` wraps tools; `signing_middleware(...)` registered
  on `ExecuteToolStage` signs every call, `MCPClient` tools included, after any
  Input middleware has run. A refusal comes back as an error tool result.
- **LlamaIndex**: `sign_tools` takes `FunctionTool` objects, plain functions
  and other tools (`QueryEngineTool`, the tools `McpToolSpec` loads), and signs
  both the sync and the async path. A workflow `Context` argument is not
  signed.
- **Claude Agent SDK**: `sign_tools` signs your own tools before
  `create_sdk_mcp_server` serves them (a refusal is an error result).
  `signing_hook(...)` is a `PreToolUse` hook that signs every call, built-in
  tools and external MCP servers included; a call that cannot be signed is
  denied with the refusal as the reason. The hook never raises. Keep
  `on_failure="block"` on its `HookMatcher`, and put it last, after any hook
  that rewrites the input. Claude Code names an MCP tool
  `mcp__<server>__<tool>`; `action=mcp_server_action("calendar")` signs the
  tools of that server under their own names.
- **Mastra**: `signMastraTools(tools, options)` takes the record of tools made
  with `createTool` and returns a new record. Each tool keeps its class; its
  context carries `vouchCredential`. The options are those of
  `signAiSdkTools`. `@mastra/core` is an optional peer dependency.

Where a framework has two entry points (a tool wrapper and a middleware or
hook), use one of them per tool, so each call is signed once. Offline examples
for each are `examples/05_integrations/11_agent_framework.py` to
`16_mastra.ts`. The full guide is `docs/integrations/agent-frameworks.md`.

## Verifying on the receiving side

Verification is one line too. It is the counterpart to `sign_tools`.

```python
import vouch

# Name the issuers you trust. A did:key is accepted once it is listed (or its
# key is passed with public_key=); a did:web issuer's key is read from its DID
# document.
ok, passport = vouch.verify(credential, trusted_roots=["did:key:z6Mk..."])
```

To apply a policy file's trust settings to a plain verification, pass
`policy=`: `vouch.verify(credential, policy=load_policy())`. A credential from
an issuer the policy does not trust comes back not valid.

For anything that decides whether a call may run, use a guard. Every receiving
adapter in this page (functions, MCP servers, web routes, Hasura, OpenAI tool
calls and A2A cards) sits on one engine, `Guard(policy).check(credential,
Call(...))`, and reads one policy file, `vouch-policy.json`.

### One policy file

```bash
vouch policy init --target api.example.com
vouch policy check
```

`vouch policy init [FILE] [--target T] [--force]` writes a starter file.
`vouch policy check [FILE]` loads the file, lists every problem with its place in
the file, and prints the policy as it will be applied. A service looks for the
file at the path you pass, then `VOUCH_POLICY`, then `./vouch-policy.json`.
Python and TypeScript also read `.yaml` and `.yml` (Python needs
`pip install "vouch-protocol[yaml]"`). Go reads JSON only. Its sections are
`trust`, `credential`, `checks`, `rules`, `freshness`, `network`, `heartbeat`
and `signing`. A small file for an API that trusts one issuer:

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

Unknown keys, duplicate keys, `NaN` and a file other users can write to are
refused, and every problem is listed with its JSON pointer. A JSON Schema ships
at `schemas/vouch-policy-1.json`.

### What every guard does

- A credential may last one hour at most by default (`credential.maxLifetime`,
  never more than 12 hours).
- The credential is bound to the exact call: the action, the target and the
  resource are always compared exactly.
- Each accepted credential is remembered and works once. It is marked used only
  after every other check passed, so a refused call does not use it up.
- Rules always apply. A guard that has no rules does not start.
- The resource is `METHOD <url>` with an upper-case method. A POST, PUT or PATCH credential covers the body too (`POST <url>#sha256:<hex>`, an empty body hashes zero bytes), and so does a DELETE that has a body. `bindBody: false` (`bind_body=False` in Python) leaves it as `METHOD <url>`.
- With `trust.roots` set, an issuer you did not list is accepted when it holds a
  delegation chain from a root, within its grant (`acceptDelegates`). A
  credential with no chain is accepted only from a root itself.
- A credential travels in the `Vouch-Credential` header (a SessionVoucher in
  `Vouch-Session-Voucher`).
- Blocking a DID is revocation: give the guard a revocation registry
  (`Guard(policy, revocation_registry=registry)`).
- A refusal carries one of a fixed list of strings (`vouch.guard.REASONS`), such
  as `no credential`, `untrusted issuer`, `credential did not verify`,
  `credential does not match request`, `credential already used`,
  `credential revoked`, `no live session`, `trust below threshold`,
  `authority not fresh`, `no matching rule` and `resource outside scope`. Over
  HTTP they map to 401 (caller not established), 403 (not allowed), 503 (guard
  could not answer) and 413 (too large).
- How fresh a caller's authority must be is the policy's `freshness` section
  (tiers `routine`, `sensitive` and `critical`), with the trusted validators in
  `heartbeat.trustedValidators` and `heartbeat.quorum`.

### Guard a plain function

```python
import json
from vouch import Agent, Guard, load_policy
from vouch.exceptions import Refused
from vouch.guard import call_resource, current_passport, require

agent = Agent(persist=False)
json.dump({
    "version": 1,
    "target": "ledger",
    "trust": {"issuers": [agent.did]},
    "rules": [{"did": agent.did, "allow": [{"action": "transfer", "resource": "**"}]}],
}, open("vouch-policy.json", "w"))

guard = Guard(load_policy("vouch-policy.json"))

@require(guard)
def transfer(amount: int, to: str, *, credential: str = "") -> str:
    return f"{current_passport().iss} sent {amount} to {to}"

# The credential names the function and its exact arguments.
resource = call_resource({"amount": 10, "to": "bob"})
credential = agent.sign(action="transfer", target="ledger", resource=resource, valid_seconds=60)
print(transfer(10, "bob", credential=json.dumps(credential)))

try:
    transfer(99, "bob", credential=json.dumps(credential))
except Refused as err:
    print(err.decision.reason)        # credential does not match request
```

`require(guard, action=..., resource=...)` guards one function, and
`require_all(guard, functions)` guards several. The credential comes in the
`credential` keyword. A refusal raises `vouch.exceptions.Refused` and its
`.decision` says why. To decide a call yourself, use
`guard.check(credential, Call(action=..., resource=...))`, which returns a
`Decision` with `.allowed`, `.reason`, `.detail`, `.passport` and `.rule_id`.

### Guard a web route

For a web service, install the FastAPI extra: `pip install "vouch-protocol[fastapi]"`.
The route guard reads the credential from the `Vouch-Credential` header,
verifies it, checks that it names this exact call, and answers 401, 403, 503 or
413 before the handler runs.

```python
from fastapi import Depends, FastAPI
from vouch import Guard, load_policy
from vouch.guard.fastapi import RouteGuard

app = FastAPI()
route_guard = RouteGuard(Guard(load_policy()))      # one per app

@app.post("/charge")
async def charge(passport=Depends(route_guard(action="charge"))):
    return {"agent": passport.iss}
```

The caller signs a credential for the exact request and sends it in a header.
The resource is the upper-case method and the URL. For a POST, PUT or PATCH (and a
DELETE that has a body) a digest of the body follows, which `http_resource` builds:

```python
import json
from vouch import Agent
from vouch.guard import http_resource

caller = Agent(persist=False)      # in your deployment, the issuer is a separate service or agent
body = b'{"amount": 10}'
credential = caller.sign(
    action="charge",
    target="api.example.com",
    resource=http_resource("POST", "https://api.example.com/charge", body),
    valid_seconds=60,
)
headers = {"Vouch-Credential": json.dumps(credential)}
```

The guard will not be built until the policy says who may call it. Use one of
these in `trust`:

- `issuers`: only these DIDs, with their keys found from the DID (offline for a
  `did:key`, from the DID document for a `did:web`).
- `keys`: a map of DID to public Multikey, checked offline.
- `roots`, with `acceptDelegates`: issuers, or the start of delegation chains,
  you trust.
- `allowAnyIssuer`: a deliberately open endpoint, where any caller with a key
  that resolves (a fresh `did:key` is enough) is accepted. The rules still apply.

`resource=` on the dependency gives a fixed string or a function of the request
in place of the URL. `bind_body=False` leaves the body out. `credential.maxBytes`
(default 256 KiB) caps what the guard reads, and a header or body over it
answers 413.

A guard remembers every credential it accepts until it expires, so the second
use answers 401 with `credential already used`. That memory belongs to one
process. With several workers, give them one store in the policy:
`"network": {"replayStore": "redis://..."}` (needs the `redis` extra).

## Delegation: principal to agent in one line

A human or supervisor grants an agent narrow authority, and every action the
agent signs is chained under that grant. The protocol enforces that a worker can
only narrow the authority, never widen it. A call outside the grant is not run:
it raises `SigningRefusedError`.

```python
import vouch

grant = vouch.delegate(action="charge", target="api.payments.example.com",
                       resource="invoices", to=agent_did, signer=principal_signer)

# Name the action, the target and what each call acts on. The resource sits
# under the grant's resource and is filled from the call's own arguments.
agent.tools = vouch.sign_tools(
    [charge_invoice], parent=grant,
    action="charge", target="api.payments.example.com",
    resource="invoices/{invoice_id}",
)
```

`parent=` also works on `@signed` and `sign_intent`. Pass the delegate's DID as `to=`:
a child credential can only be issued by the delegate the grant names, and only
within the grant.

## Policy rules: action, target, resource

Rules match the same three fields a Vouch Credential binds in its intent:
`action`, `target`, and `resource`. They are the `rules` section of the policy
file, and every guard applies them:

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

Each entry names a DID and the things it may do. The DID `"*"` matches any DID.
An optional `id` names the rule in the logs, and an optional `tier` sets the
freshness tier for the calls the rule allows. In a resource pattern, `*`
matches exactly one path segment and `**` matches any number. So `reports/**`
covers `reports/q3.txt` and `reports/2026/q3.txt`, but not `secrets/keys.txt`.
Resources are normalised before matching, so a path like `reports/../etc/passwd`
cannot slip through a `reports/**` rule.

Anything that does not match a rule is refused, and so is a policy file that
does not load. To check a rule on its own:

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

`decision.reason` is one of a small set of stable strings you can log and alert
on: `no matching rule`, `resource outside scope`, `unknown did`,
`invalid resource`, `malformed rules`. The Python, TypeScript and Go rule
matchers are checked against the same shared decision vectors, so a rule means
the same thing in every language.

## A Vouch-protected MCP server

`vouch.guard.mcp.FastMCP` is a drop-in replacement for the MCP SDK's `FastMCP`.
Every tool registered on it is protected by default, whether it is added with
`@mcp.tool()`, `mcp.add_tool(fn)` or `FastMCP(tools=[...])`. A call has to arrive
with a Vouch Credential that verifies, comes from a trusted issuer, authorises
that exact call, and passes your rules, before the tool body runs. Install it
with `pip install "vouch-protocol[mcp]"`.

```python
from vouch.guard.mcp import FastMCP     # replaces: from mcp.server.fastmcp import FastMCP

mcp = FastMCP("files")                   # reads vouch-policy.json

@mcp.tool(resource=lambda args: args["path"])
def read_file(path: str) -> str:
    return open(path).read()
```

The server reads `vouch-policy.json` from the folder it runs from, or from
`VOUCH_POLICY`, or you pass `FastMCP("files", policy=...)` or
`FastMCP("files", guard=...)`. A policy that says nobody may call (no
`trust.issuers`, `trust.keys` or `trust.roots`) or has no rules stops the server
from starting, so it never starts unprotected.

To protect a server you built another way, call
`vouch.guard.mcp.guard_server(server, guard=Guard(policy))`. It guards every
tool on it. A server with a tool that reached the SDK some other way refuses to
run, and refuses a call to that tool.

A server built on the SDK's low-level `Server` is guarded at the handler for
`tools/call`, so every call goes through the guard first, including a handler
registered after `guard_server()`. `guard_server()` raises `TypeError` for an
SDK server whose dispatch it cannot reach, and never marks such a server as
guarded. A tool function already protected by one server and registered on
another is checked again against the second server's own policy.

A tool opts out with `@mcp.tool(unprotected=True)`, which logs a warning when it
is registered and on every call. Resources and prompts are not checked: they are
served as the SDK serves them, so keep anything that acts, or reads something
sensitive, in a tool.

By default a credential authorises one call with one set of arguments (the
arguments the tool function receives once the SDK has filled in defaults). The
`resource=` argument above loosens that to a chosen value, which is what lets a
rule glob over paths or table names. A client cannot read the `resource=`
function, so it has to be told what the server computes (see `SignEachCall`
above).

### How the client gets a credential

The client signs each call itself and sends the credential in the MCP request's
`_meta`, under `com.vouch-protocol/credential` (`vouch.guard.CREDENTIAL_META_KEY`).
That keeps it out of the model's sight. The credential's action is the tool's
name, its target is the policy's `target` (the server's name by default), and
its resource is what the tool's `resource=` returns.

```python
from vouch import sign_intent
from vouch.guard import CREDENTIAL_META_KEY

credential = sign_intent("read_file", target="files", resource="reports/q3.txt",
                         valid_seconds=60)
result = await session.call_tool(
    "read_file", {"path": "reports/q3.txt"}, meta={CREDENTIAL_META_KEY: credential}
)
```

Sign a new credential for every call, because each one works once. A client that
cannot set `_meta` passes the credential as the optional `credential` argument
instead, and `_meta` wins when both are present. In LangChain and LangGraph,
`SignEachCall` (above) does all of this for every tool call.

A client can also ask the `vouch-mcp-signer` server for a credential: its `sign`
tool returns one. That server signs only what its own rules allow, so its policy
needs a rule for the server's DID (`vouch whoami` prints it).

A refused call returns `{"error": "refused", "reason": ...}`, with one of a fixed
set of reasons: `no credential`, `resource outside scope`,
`credential does not match request`, and so on. The body never ran. The server
logs one line per decision, with a digest of the arguments and never the
arguments.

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
| `network.replayStore` | `"memory"`, or a `redis://...` address that shares the replay store between replicas. It is checked once at start, and the server refuses to start when it does not answer. If the store cannot answer during a call, the call is refused with `replay store unavailable`. Needs the `redis` extra. |

Each credential works once. That memory is per process unless you set
`network.replayStore` (or `VOUCH_REPLAY_STORE`), so run several replicas with a
shared store.

When your rules refuse a call before its credential is checked, the guard still
verifies the credential, without using it up. A genuine credential gets the
rules' own reason (for example `resource outside scope`). A credential that does
not verify gets the ordinary refusal for that failure, so a forged one learns
nothing about your rules. The TypeScript guard does the same.

This is the receiving side. The `vouch-mcp-signer` server issues credentials,
and every tool of it that signs checks your rules first (`sign`, `delegate`,
`create_session`, `disclose_ai_origin` and `create_authority_state`). It cannot
stop a client from calling some other tool server, so the check belongs where the
work happens.

Working examples: `examples/mcp_server/` for the filesystem,
`examples/mcp_server_sqlite/` where the resource is a SQL table name, and
`examples/mcp_server_ts/` for the TypeScript equivalent.

The same one line works in TypeScript, with `@vouch-protocol-official/mcp-guard`
(a thin adapter over the SDK's `Guard`):

```ts
import { McpServer } from '@vouch-protocol-official/mcp-guard';
import { z } from 'zod';
// replaces: import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';

const server = new McpServer({ name: 'files', version: '1.0.0' });

server.registerTool(
  'read_file',
  { inputSchema: { path: z.string() }, resource: (args) => args.path as string },
  async ({ path }: { path: string }) => ({ content: [{ type: 'text', text: read(path) }] }),
);
```

For a server built another way, `guardServer(server)` from the same package
guards it, and a refusal surfaces as `VouchRefusedError`. The rules are in both
SDKs too, and both are checked against the same shared decision vectors.

## n8n

`N8NHelper` returns a ready-to-paste Python Code Node snippet and can sign a
single workflow item.

```python
from vouch.integrations.n8n import N8NHelper

snippet = N8NHelper.get_code_node_snippet()
token = N8NHelper.sign_workflow_item({"order_id": "A-1001"})
```

Set `EXTERNAL_PYTHON_PACKAGES=vouch-protocol` plus `VOUCH_KEY` and `VOUCH_DID` in
the n8n environment so the Code Node can import and sign.

## Hasura

A Hasura auth webhook that verifies an incoming credential and returns Hasura
session variables. `HasuraWebhook` takes a guard and the URL of your GraphQL
endpoint. The credential comes in the `Vouch-Credential` header and names the
action `hasura.request` and that URL as its resource. The webhook then maps the
verified issuer to a Hasura role. Who may call is in the policy file, as for any
guard. To refuse a revoked DID, give the guard a revocation registry:
`Guard(policy, revocation_registry=registry)`. Install it with
`pip install "vouch-protocol[hasura]"`.

```python
from vouch import Guard, load_policy
from vouch.guard.hasura import HasuraWebhook, RoleMapping

webhook = HasuraWebhook(
    Guard(load_policy()),
    resource="https://api.acme.com/v1/graphql",
    roles=RoleMapping(
        org_roles={"acme.com": "acme_admin"},                         # this exact DID
        org_prefix_roles={"did:web:acme.com:agents:": "acme_agent"},  # every DID under it
    ),
)
ok, session_vars = webhook.authenticate(request.headers)
```

`org_roles` names exact DIDs: a bare domain such as `acme.com` stands for the
one DID `did:web:acme.com`, and never covers other paths or subdomains of that
host. To give a role to every DID under a prefix, list the prefix in
`org_prefix_roles`. `did_roles` maps one exact DID, and an issuer acting through
a delegation chain gets `delegated_role`. Success returns
`(True, session variables)` and a refusal `(False, {"error": reason})`.
`create_webhook_app(guard, resource=...)` serves it as a small Flask app
(`GET /auth`, `GET /health`). Point Hasura's `authorization_webhook` at the
`/auth` endpoint. Each credential works once per process, so with several
workers share one replay store through the policy's `network.replayStore`.

## Streamlit

UI components that render a verification seal or a detailed card.

```python
from vouch.integrations.streamlit.seal import vouch_seal_component, vouch_verification_card

vouch_seal_component(is_verified=True, agent_name="Finance Bot")
vouch_verification_card(agent_name="Finance Bot", agent_did="did:web:agent.example.com",
                        is_verified=True, reputation_score=82)
```

## Model Context Protocol (MCP) signer

Vouch Protocol ships a standalone MCP server (stdio) for Claude Desktop, Cursor,
and other MCP clients. Install it with `pip install vouch-mcp-signer` (the same
as `pip install "vouch-protocol[mcp-signer]"`) and run it with the agent
identity in the environment:

```bash
export VOUCH_KEY=~/.vouch/keys/agent.json
export VOUCH_DID='did:web:agent.example.com'
vouch-mcp-signer --policy vouch-policy.json
```

`vouch mcp-signer` starts the same server. Its flags are `--policy`,
`--allow-caller-time`, `--traceback`, and `--aat-chain`, `--aat-holder-key` and
`--aat-root-key` for sourcing authority from an AAT delegation chain.

The server exposes the full Vouch Protocol trust surface as MCP tools: issue and
verify credentials (`sign`, `verify`); identity, sessions, and revocation
(`get_identity`, `create_session`, `check_revocation`); key hygiene and DID
inspection (`scan`, `decode_did`); delegated authority and the rule check
(`delegate`, `check_action`); trust-over-time and AI-origin disclosure
(`check_trust`, `disclose_ai_origin`); reputation and authorship attribution
(`reputation`, `attribute`); and offline / disconnected-edge decisions
(`evaluate_freshness`, `verify_disconnected_edge`).

The server exposes 24 tools in all, including `check_action_aat` and four
`robot_*` checks (`robot_check_action`, `robot_check_conformance`,
`robot_verify_conformance_attestation`, `robot_verify_credential`).

Every tool that signs (`sign`, `delegate`, `create_session`,
`disclose_ai_origin`, `create_authority_state`) consults the policy's `rules`
first, using the rule for the server's own DID, so that DID needs an entry in
your policy (or `signing.allowAnyAction`). An intent your rules forbid never
becomes a credential; the caller gets a structured refusal instead. Nothing it
signs lasts longer than `signing.maxValidity` (default 1 hour).

`verify` answers `UNTRUSTED ISSUER` for any issuer outside the policy's
`trust.issuers`, `trust.keys` and `trust.roots` and the server's own DID, however
valid the signature. It takes `expected_action`, `expected_target` and
`expected_resource`, so a credential for some other intent is refused. A
credential verifies once per server. To run it over HTTP, set
`VOUCH_MCP_TRANSPORT=http`. It binds to `127.0.0.1` unless you set
`VOUCH_MCP_HOST` and its port is `VOUCH_MCP_PORT`. The HTTP transport has no
authentication of its own, so the server logs a warning when the host is not a
loopback address. Behind any other address, put an authenticating proxy: the
proxy decides who may ask the server to sign.

`verify` takes the issuer's key from the issuer: a `did:key` carries its own, a
trusted `did:web` issuer's comes from its DID document, and a credential issued
under the server's own DID is checked with the server's key. A `public_key` you
pass counts only for a `did:key` issuer that encodes exactly that key. Otherwise
it is ignored and the answer says so. `trusted_issuers` can only narrow the
trusted set, never add to it. A credential that names no issuer DID is answered
as malformed. `check_intent_freshness` follows the same rule for `public_key`.
`verify_authority_state` and `verify_disconnected_edge` check under the key you
give, and say so when that key was not checked against the issuer.

`create_session` needs a `decay_lambda` above 0 and at most 1 (per second) and an
`initial_trust` from 0 to 1. `create_authority_state` takes an `authority_epoch`
from 0 to 2**53 - 1 that is greater than the last one the server published for
that subject and at most `freshness.authorityEpochMaxStep` more (default 1). The
rules check the resource `<subject DID>/<status>`, for example
`did:web:example.com/*` for every status or `did:web:example.com/suspended` for
suspending only. The server keeps the last epoch across restarts in
`$VOUCH_DIR/mcp` (`~/.vouch/mcp` by default). `delegate` needs rules that give
the delegatee the same action and target, and a rule ending in `**` for the
resource and everything under it (`resource/*` is not enough).

`check_revocation` looks at a credential's status list only for an issuer the
server trusts (the policy's trust section, or the server itself). It verifies the
credential, then the status list its issuer signed, and answers `ACTIVE`,
`REVOKED`, `SUSPENDED`, `UNAVAILABLE`, `UNTRUSTED ISSUER` or `INVALID`; anything
it cannot check is `UNAVAILABLE`, never `ACTIVE`. `check_intent_freshness`
verifies a reasoned action's signature, then whether its escrow-witnessed seal
is fresh enough for the action's tier.

## Models, media, transports and agent cards

Each of these checks something specific. Say whom you trust, and what the
verifier looks at.

- **Model files** (`vouch.integrations.safetensors`, `vouch.integrations.mlflow`).
  The credential is bound to a SHA-256 over the whole artifact: for safetensors,
  the whole file except the credential itself (header, tensor names, dtypes,
  shapes, offsets and the weights); for MLflow, the whole file tree. Changing a
  weight, renaming a tensor or adding a file breaks verification. Verifying needs
  a key to trust: `expected_issuer=`, `public_key=` or `trusted_roots=`. With none
  of them the model does not verify. Files signed by the first versions (tensor
  bytes only) are refused, with a reason that asks you to sign them again.
- **C2PA media**. A C2PA manifest counts as valid only when its own validation
  state is Valid or Trusted and it reports no failures. A name or DID written
  into a manifest is not an identity. Identity comes from a Vouch Protocol
  credential bound to the manifest. A version 2 identity (`identity_version: 2`)
  covers the DID, name, email, tier, dates, what the image shows, the signing
  certificate, the title and the claim generator, so an identity copied into
  another manifest reads as unverified. The result lists `unverified_fields`
  (version 2 leaves only the signing time uncovered). Only manifests embedded in
  the file are read, and nothing is fetched. Audio signing needs a certificate
  chain and an Ed25519 key. `AudioVerifier` reads the embedded manifest and
  reports `signer_did` only when a credential ties the identity to the manifest.
- **Native media signatures** (`vouch media sign`). The signer's key is checked
  against the DID the record names, and every field the verifier shows is signed.
  Record version 3.2 is current: it covers the whole file. Versions 3.1 and 3.0
  still verify, with a warning, and `vouch media verify IMAGE --min-version 3.2`
  accepts only records that cover the whole file.
- **The media server** (`vouch media serve`, from `vouch.servers.media`). It
  listens on `127.0.0.1:21001` by default, set with `VOUCH_MEDIA_HOST` and
  `VOUCH_MEDIA_PORT` (or `--host` and `--port`). Every request except the health
  checks sends `Authorization: Bearer <token>`: `VOUCH_MEDIA_TOKEN`, or the token
  the server keeps in `$VOUCH_DIR/media-token`, which also limits it to this
  machine. Another address needs a token. It signs with the key `VOUCH_KEY`
  names, and the policy file's `network.allowedOrigins` and `network.allowedHosts`
  say which web origins and host names it serves. Pass `--trust-anchors` the PEM
  file of the C2PA trust list (a PEM file with text around the certificates is
  accepted), and `--max-body-bytes` to cap a request.
- **The signing sidecar and the browser extension**. The one Go sidecar (port
  8877) is what the browser extension and the SDK clients talk to. A browser
  origin must be listed in the policy's `network.allowedOrigins` (which accepts
  `chrome-extension://...` and `moz-extension://...` origins besides http and
  https), and then every call carries a token. With `signing.consent` set to
  `first-use` or `always`, the sidecar asks the person at the machine before it
  signs, and `POST /sign/content` signs text for the extension.
- **The browser extension**. A signer you have not trusted shows as "Not
  verified", with a "Trust this key" button. Trusting a key takes an explicit
  click and a confirmation, and a later block signed by a different key for the
  same email shows "Identity Changed!".
- **A2A agent cards** (`vouch.guard.a2a`). `check_agent_card(guard, card)` needs
  the issuer to be in `trust.issuers` or `trust.keys`. Otherwise the card
  verifies only when its issuer is the `did:web` of the same host as the card's
  https url. The credential carries a digest of the whole card, so a credential
  lifted onto another card is refused. `vouch.integrations.a2a` binds a card to a
  Vouch Protocol identity.
- **AAT chains**. `verify_chain_file(path, expected_root=...)` takes the root key
  from your own configuration. A chain file's own root key is never the anchor.
  The MCP signer reads it from `--aat-root-key`.
- **Transports** (`vouch.profiles.transport`). Outbound requests go to the
  address that was checked, so a name that resolves differently a second time
  cannot redirect them. A rendezvous keeps a record only when its sequence number
  is newer than the one it holds for that DID, and caps a record's lifetime at 24
  hours. The rendezvous client refuses a record for another facet, a record with
  no sequence number, and one older than the newest it has accepted. The server
  limits how fast one source can add new records (answering 429), reads at most
  16 KiB per record (413 beyond that) and holds at most 100,000 records (503 for
  a new one when full). An envelope's `content_digest` is an unkeyed hash that
  detects accidental corruption. The proof inside the payload is what
  authenticates it.
- **Claude Code attribution** (`vouch attribute`). The hooks sign each edit with
  an AI-session key kept in `~/.vouch/attribution-keys/`, and `vouch attribute
  verify --ai-key did:key:...` pins the AI key you expect.

## Spend, targets and resources in the wrappers

- `amount=` on `vouch.signed`, `vouch.sign_tools` and the LangChain,
  LangGraph, CrewAI and AutoGen wrappers, the OpenAI wrappers, the Google ADK
  `VouchIntegrator` and `SignEachCall` signs what each call spends
  (`intent.amount`). Under a grant with `policy.maxSpend`, a call must state
  its amount, and a call over the cap does not run.
- OpenAI: `signed_tool` and `sign_tools` take `target` and `resource` as a
  string, a template filled from the call's arguments (such as
  `calendar:{user}/{day}`) or a function. Under a grant the target defaults to
  the granted target. A `FunctionTool` call that cannot be signed answers the
  model with the refusal.
- Google ADK: `VouchIntegrator` takes `parent`, `resource`, `target`,
  `amount` and `valid_seconds`. It never runs a tool unsigned: a call that
  cannot be signed raises `SigningRefusedError`. Cloud Logging is off unless
  you pass `enable_cloud_logging=True`.
- TypeScript: `signAiSdkTools` for the Vercel AI SDK and `signMastraTools`
  for Mastra (see the TypeScript SDK reference).
- Agent Framework, Pydantic AI, Strands, LlamaIndex and the Claude Agent SDK
  take `amount=`, `parent=`, `target=` and `resource=` the same way, and never
  run a tool unsigned.

## Goose

Block's Goose loads its tools from MCP servers. Vouch Protocol ships one
(`vouch-mcp-signer`), so register it as a Goose extension:

```bash
pip install "vouch-protocol[goose]"
python -c "from vouch.integrations.goose import install; print(install())"   # writes the extension into ~/.config/goose/config.yaml
```

## Browser and mobile

For human-in-the-loop signing from a web app, use the TypeScript SDK
(`npm install @vouch-protocol-official/sdk`) so the user's key stays on the
device and the user approves each signature.

## When to integrate Vouch Protocol

A pragmatic checklist:

- The action has real-world consequences (money, health, legal, safety)? Integrate.
- The action is irreversible or hard to reverse? Integrate.
- Audit or compliance asks "who authorized this?" Integrate.
- The action is in a regulated sector (healthcare, finance, government)? Integrate.
- The action is purely informational (search, summarize)? Optional, sometimes worth it for the audit-trail value alone.
- The action is internal and trusted? Often skip Vouch Protocol and save the latency.

The integration tax is small (single-digit milliseconds for signing, about
3 ms for the post-quantum profile). The audit-trail value is large.
