# Signed tool calls in more agent frameworks

Vouch Protocol signs every tool call your agent makes, in code, before the tool runs. The model never has to remember to sign, and it cannot skip it.

This page covers six frameworks:

| Framework | Language | Install | Entry points |
|---|---|---|---|
| Microsoft Agent Framework | Python | `pip install "vouch-protocol[agent-framework]"` | `sign_tools`, `signing_middleware` |
| Pydantic AI | Python | `pip install "vouch-protocol[pydantic-ai]"` | `sign_tools`, `sign_toolset` |
| AWS Strands Agents | Python | `pip install "vouch-protocol[strands]"` | `sign_tools`, `signing_middleware` |
| LlamaIndex | Python | `pip install "vouch-protocol[llama-index]"` | `sign_tools` |
| Claude Agent SDK | Python | `pip install "vouch-protocol[claude-agent-sdk]"` | `sign_tools`, `signing_hook` |
| Mastra | TypeScript | `npm install @vouch-protocol-official/sdk @mastra/core` | `signMastraTools` |

The Python modules live under `vouch.integrations` (`agent_framework`, `pydantic_ai`, `strands`, `llama_index`, `claude_agent_sdk`). Pydantic AI, LlamaIndex and the Agent Framework need Python 3.11 or later. Strands and the Claude Agent SDK need Python 3.10 or later.

## What happens on every call

Think of it as a signed work order. Before the tool runs, the wrapper writes down who is asking (the agent's identity), what it wants to do (the tool's name) and what it is acting on (the call's arguments), and signs that. Then the tool runs.

1. The call is signed as a Vouch Credential. The action is the tool's name. The target is the one you give, else the granted target, else `<framework>:tool`. The resource is the one you give, else the JCS form of the call's arguments, which is what a Vouch Protocol guard compares by default.
2. If the agent works under a grant (`parent_credential=`), the call is signed as a link of that grant's chain. The grant can only narrow what the agent may do.
3. If the call cannot be signed, the tool does not run. The model gets the refusal as the tool's answer, so it sees why and the run goes on.

A function you signed yourself with `@signed`, and passed in with no settings of its own, is left as it is: it signs, or refuses, each call itself. Its refusal is an error from inside the tool, so the framework reports it the way it reports any tool error, and Pydantic AI stops the run. `on_refused` does not apply to it. [Deterministic signing](deterministic-signing.md) says what each framework shows the model.

A call cannot be signed when:

- there is no identity to sign it (run `vouch init`, or pass `signer=`);
- its arguments cannot be signed as they are: a path with a `..` part, an amount below zero, or a value with no exact JSON form, such as text that is not valid Unicode;
- the signer fails, or gives back something other than the credential for that call (an adapter around an `AgentIdentity` hands back the very object `AgentIdentity.sign` returned, never a copy);
- it reaches outside the grant (another action, target or resource);
- it spends more than the grant's `maxSpend`, or does not say what it spends under a grant that caps spend;
- the grant has expired.

A tool never runs unsigned on its own. Anything a wrapper does not know how to sign is refused with `TypeError` when you wrap it, so it cannot slip through. In Python, only your computer's admin account can let calls that cannot be signed run unsigned: `vouch unsigned run` prints the one line to run with `sudo` (see [deterministic signing](deterministic-signing.md)). No code argument and no environment variable turns it on, and a call under a grant, or one refused for its own arguments, is still refused. The TypeScript wrappers always refuse.

The refusal the model sees starts with `Refused by Vouch Protocol, so the tool did not run:` and then says why. Pass `on_refused="raise"` to raise `SigningRefusedError` instead. In TypeScript, the AI SDK wrapper's `onRefused: 'throw'` throws `AiSdkSigningRefused`.

## The options

Every wrapper takes the same options:

| Option | What it does |
|---|---|
| `signer` | Who signs. Default: the identity `vouch init` saved, or the key `VOUCH_KEY` names. Pass a helper made with `lead.helper(...)`, and its calls are signed under the job card it holds (from 5.1.0). |
| `parent_credential` | The grant, or grant chain (root first), every call is signed under. Default: the one the signer holds, else the one `VOUCH_GRANT` names. |
| `action` | The intent's action: a name, or a function of the tool's name. Default: the tool's name. |
| `target` | A string, a template such as `"calendar:{user}"` filled from the call's arguments, or a function of the arguments. |
| `resource` | Like `target`. Under a grant that narrows the resource, pass a template that names the arguments, for example `"calendar:{user}/{day}"`. |
| `amount` | The argument that holds what a call spends, or a function of the arguments. Signed as `intent.amount` and checked against the grant's `maxSpend`. |
| `valid_seconds` | How long each call's credential stays valid. |
| `post_quantum` | `True` signs with Ed25519 and ML-DSA, `False` with Ed25519 alone. Default: both, or Ed25519 alone for a helper under its job card. |
| `guard` | A `vouch.Guard` that checks and counts each call under a job card before the tool runs (from 5.1.0). See [below](#a-helper-under-a-job-card). |
| `on_signed` | Receives each credential, for your log or to pass on. If it raises, the call is refused and does not run. It must be a plain function: nothing awaits it, so an async one is refused when the tool is made. |
| `on_refused` | `"answer"` (the default) or `"raise"`. A function you signed with `@signed` refuses for itself, so it does not use this. |

The credential for the call in progress is also available to the tool body as `vouch.current_credential()`.

## A grant, step by step

A person lets an agent read Alice's calendar, and nothing else:

```python
import vouch

grant = vouch.delegate(
    action="read_day",
    target="calendar",
    resource="calendar:alice",
    to=agent_did,
    signer=person,
)
```

The agent signs each call under it. A call for Alice's Monday runs. A call for Bob's Monday is refused, because `calendar:bob/monday` is not inside `calendar:alice`:

```python
tools = sign_tools([read_day], parent_credential=grant, resource="calendar:{user}/{day}")
```

To cap spend, give the grant a `max_spend` and tell the wrapper which argument holds the amount:

```python
grant = vouch.delegate(action="pay", target="bank", resource="invoices",
                       to=agent_did, signer=person, max_spend=100)
tools = sign_tools([pay], parent_credential=grant, resource="invoices/{invoice}", amount="total")
```

A helper agent can work under part of the agent's grant. The agent passes it on with `vouch.delegate(..., parent_credential=grant, to=helper_did)` and hands the helper `vouch.grant_chain(grant, sub_grant)` as its `parent_credential`. A guard that trusts the person (`trust.roots`) accepts the helper's calls.

The grant does not have to be in the code. Start the agent with `VOUCH_GRANT=grant.json`, and every wrapper on this page signs under the grant in that file. `parent_credential=` in code comes first.

## A helper under a job card

From 5.1.0 (TypeScript SDK 6.1.0), a [job card](https://vouch-protocol.org/help/#job-card-limits) works in every wrapper on this page, and in the LangChain, LangGraph, CrewAI, AutoGen, OpenAI and Google ADK ones. Make the helper, and pass it as the `signer`:

```python
helper = lead.helper(actions=["look_up_customer"], parent_credential=card)
tools = sign_tools([look_up_customer], signer=helper, guard=guard)
```

- **The card comes by itself.** The helper holds its grant, so you pass no `parent_credential`. If you do pass one, that one is used. `VOUCH_GRANT` comes last.
- **Pass the helper itself, not `helper.signer`.** The bare signer holds no grant.
- **Give each agent its own list.** `sign_tools` returns signed copies, so the same tools can be signed for the lead and for each helper: `a = sign_tools(tools, signer=first)`, then `b = sign_tools(tools, signer=second)`. The tool you passed is signed too, for the first agent. Sign it for a second agent, and that one refuses to run, so use the lists. Two kinds of tool cannot be signed where they are: a LlamaIndex tool that is no `FunctionTool` or has a `call` of its own, and a Strands tool that is not made with `@tool` or has a `stream` of its own. There, only the tool in the list signs, and the one you passed runs unsigned.
- **Do the work in the function or in `_run`.** That is what `sign_tools` signs, in a tool class of your own too. Your class may also have its own `invoke` or `run`, as long as it goes on to `_run`. If it answers without that, or its own call was refused and the answer does not say so, the log has a warning. (When it tries another tool, and that one is refused, it may go on another way.) With `guard=`, the answer is held back with an error when no signed call was allowed, though the work in that method is done by then. When one was allowed, say a payment of 100 after one of 900 was refused, the answer comes through and the log has the warning, so the AI model does not pay again. Only calls of that one run count. Two runs of the same tool at the same time each keep their own answer, in AutoGen too. That goes for an answer such as "bad input", an empty result, or a refusal in your own words too. To stop without a signed call, raise an error. When a call is refused, let the refusal through as it is: as the text, in a message, or in a list or a dict beside the answers of calls that were allowed. Other text beside the refusal still comes through when a signed call of the same agent was allowed in this same run of the tool, or when it is a single word used as a dict's key or a message's label. If you try the same call again and it is allowed, that is what counts. The same goes for a LangChain `batch` of your own. A `stream` of your own is not watched, so let it go through `invoke`.
- **An agent is its DID.** Load the same agent again, or give it a new grant, and it is no second agent: the new grant takes the place of the old one.
- **Each call signs its own arguments.** The target comes from the card, and `resource=` is not used. Change an argument after signing, even while the guard is checking, and the tool does not run. Only objects the framework passes in, such as LangChain's callbacks or AutoGen's cancellation token, are left out.
- **A tool gets only the arguments it takes.** The guard refuses a call with an argument the tool's schema does not list. A card may count by that argument, and the tool would never read it. A schema that names no arguments takes none.
- **List the arguments of a tool that takes any argument.** Nobody can say what a function with `**kwargs`, or a schema with `additionalProperties`, does with an argument it does not list. So when the card's line goes by an argument, a call that sends an unlisted one is refused. A tool that lists no arguments at all still gets the ones that line names.
- **A lead's calls carry both signatures, and a helper's carry Ed25519.** A helper is made while the job runs, so no guard knows its ML-DSA key yet. If your guard pins the helper's own ML-DSA key, pass `post_quantum=True` (`postQuantum: true`).
- **The guard says which signatures it checked.** Pin both of the owner's keys. When any agent under the card, a lead or a helper, signs with both and the guard does not know its ML-DSA key, the guard checks its Ed25519 signature, and the log and the answer (`one_signature`, `oneSignature`) name that agent. Pin its ML-DSA key too, and the guard asks for both.
- **A call your tool makes itself counts too.** When a tool runs itself or another signed tool, that is a new call. It is signed, checked and counted like any other, even with the same arguments. A value your own code fills in by itself, such as a new ID or the time, is no part of what the agent asked for, so another one there is still the same call: a value the card must check has to be an argument the agent gives.
- **`guard=` is optional.** The guard checks and counts each call right here, before the tool runs. If it says no, the tool does not run, and the refusal comes back the way that wrapper reports any refusal. A call it let through stays counted, even when the tool then fails, and the error says so.
- **The lead keeps its own calls.** With `signer=lead`, a call the card names is signed under the card. In Python, any other call is signed as an ordinary call, as in 5.0.0. To hold the lead to the card, pass `parent_credential=card` or `guard=`. In TypeScript, any other call is refused, as in 6.0.0. To sign an ordinary call on purpose there, pass `signer: lead.signer`.
- **A helper signs under its grant.** A call outside that grant does not run. So does a replica under a job card. In Python, the tools of a replica with no job card sign ordinary calls, as in 5.0.0: pass `parent_credential=grant` to sign them under its grant. In TypeScript, they sign under it always, as in 6.0.0.
- **Leave `guard=` out when a server checks the call.** A guarded MCP server counts the call itself, and a second check would refuse it as used already.

In TypeScript: `signTools({ look_up_customer }, { signer: helper, guard })`. `signAiSdkTools` and `signMastraTools` take the same options. A plain function in TypeScript does not say which arguments it takes. If your card goes by an argument and the tool takes others too, use `signAiSdkTools` with an `inputSchema` that lists them.

## Microsoft Agent Framework

```python
from agent_framework import Agent, tool
from vouch.integrations.agent_framework import sign_tools, signing_middleware

@tool
def read_day(user: str, day: str) -> str:
    """Read one day of a calendar."""
    ...

agent = Agent(client=client, tools=sign_tools([read_day], parent_credential=grant,
                                              resource="calendar:{user}/{day}"))
```

`sign_tools` takes `FunctionTool` objects made with `@tool`, or plain functions. It copies each tool and signs the arguments the framework validated, so the signed resource matches what runs.

To sign the tools an MCP server provides (`MCPStdioTool`, `MCPStreamableHTTPTool`), use the function middleware instead. It signs every function call the agent makes:

```python
agent = Agent(client=client, tools=[mcp_tool],
              middleware=[signing_middleware(parent_credential=grant, resource="calendar:{user}")])
```

## Pydantic AI

```python
from pydantic_ai import Agent
from vouch.integrations.pydantic_ai import sign_tools, sign_toolset

agent = Agent("openai:gpt-5", toolsets=[sign_tools([read_day], parent_credential=grant,
                                                   resource="calendar:{user}/{day}")])
```

`sign_tools` puts your functions in a `FunctionToolset` and wraps it. `sign_toolset` wraps any toolset you already have, an MCP server included:

```python
agent = Agent(model, toolsets=[sign_toolset(MCPServerStreamableHTTP(url), parent_credential=grant)])
```

Tools you register with `@agent.tool` go to the agent's own toolset, which is not wrapped. Pass them through `sign_tools` instead.

## AWS Strands Agents

```python
from strands import Agent, tool
from vouch.integrations.strands import sign_tools, signing_middleware

agent = Agent(model=model, tools=sign_tools([read_day], parent_credential=grant,
                                            resource="calendar:{user}/{day}"))
```

To sign every tool call, the tools of an `MCPClient` included, register the middleware on the tool stage. It signs the call after any Input middleware has run, so it signs what the tool runs with:

```python
from strands.middleware import ExecuteToolStage

agent.add_middleware(ExecuteToolStage, signing_middleware(parent_credential=grant))
```

A refused call comes back to the model as an error tool result.

Use the tools `sign_tools` returns. For a tool not made with `@tool`, or one with a `stream` of its own, only the one in that list signs, and the one you passed runs unsigned.

## LlamaIndex

```python
from llama_index.core.agent.workflow import FunctionAgent
from vouch.integrations.llama_index import sign_tools

agent = FunctionAgent(tools=sign_tools([read_day], parent_credential=grant,
                                       resource="calendar:{user}/{day}"), llm=llm)
```

`sign_tools` takes `FunctionTool` objects, plain functions, and any other LlamaIndex tool (a `QueryEngineTool`, the tools `McpToolSpec` loads). It signs both the sync and the async path of each tool. A workflow `Context` argument is not part of the signed arguments.

Use the tools `sign_tools` returns. For a tool that is no `FunctionTool`, such as a `QueryEngineTool`, or a `FunctionTool` class with a `call` or `acall` of its own, only the one in that list signs, and the one you passed runs unsigned.

## Claude Agent SDK

Sign your own tools before the in-process MCP server serves them:

```python
from claude_agent_sdk import ClaudeAgentOptions, create_sdk_mcp_server, tool
from vouch.integrations.claude_agent_sdk import sign_tools

@tool("read_day", "Read one day of a calendar", {"user": str, "day": str})
async def read_day(args):
    ...

calendar = create_sdk_mcp_server("calendar", tools=sign_tools([read_day], parent_credential=grant,
                                                              resource="calendar:{user}/{day}"))
options = ClaudeAgentOptions(mcp_servers={"calendar": calendar})
```

A refused call answers Claude with an error result that holds the refusal.

To sign every tool call, the built-in tools and external MCP servers included, add the `PreToolUse` hook:

```python
from claude_agent_sdk import HookMatcher
from vouch.integrations.claude_agent_sdk import signing_hook

options = ClaudeAgentOptions(
    hooks={"PreToolUse": [HookMatcher(hooks=[signing_hook(parent_credential=grant)], on_failure="block")]},
)
```

A signed call gets no decision from the hook, so your other hooks and permission settings still decide whether it runs. A call that cannot be signed is denied, with the refusal as the reason Claude sees. The hook never raises: a refusal, an `on_signed` callback that fails, or a malformed hook input is a deny, because the SDK treats a hook that raises as one that made no decision and would run the tool. Keep `on_failure="block"` on the `HookMatcher` so a hook that cannot run at all also stops the tool.

Claude Code names an MCP tool `mcp__<server>__<tool>`, and that is the signed action unless you pass `action=`. To sign a tool by its own name under a grant, name the servers you mean: `action=mcp_server_action("calendar")` signs `mcp__calendar__read_day` as `read_day`, and every other tool under its full name. Do not cut the server off every name (`name.split("__")[-1]`): a `read_day` tool on any other MCP server would then pass as the `read_day` your grant allows.

The hook signs the input as Claude sent it. If another `PreToolUse` hook rewrites the input (`updatedInput`), what runs is not what was signed, so put the signing hook last, and use `sign_tools` for tools whose input may be rewritten: a signed tool signs what it receives. A hook input with no tool name, or an input that is not an object, is denied.

## Mastra

```ts
import { Agent } from '@mastra/core/agent';
import { AgentIdentity, signMastraTools } from '@vouch-protocol-official/sdk';

const me = await AgentIdentity.create();
const agent = new Agent({
  name: 'calendar',
  instructions: 'Help with my calendar.',
  model,
  tools: signMastraTools({ readDay }, { signer: me, parentCredential: grant, resource: 'calendar:{user}/{day}' }),
});
```

`AgentIdentity` is the Vouch Protocol class that holds an identity and signs with it. It is not the Mastra `Agent`.

`signMastraTools` takes the record of tools you give the Agent, made with `createTool`, and returns a new record. Each tool keeps its class, so Mastra still treats it as a Mastra tool. The tool's context carries its credential as `vouchCredential`. The options are those of `signAiSdkTools`, and the default target is `mastra:tool`. `@mastra/core` is an optional peer dependency.

## Use one way per tool

Each framework with two entry points (a tool wrapper and a middleware or hook) signs at either place. Use one of them for a given tool, so each call is signed once.

If a tool signed with `guard=` also runs inside a middleware or a signed toolset, its guard still checks each call, and the job card counts it once. Give the outer one another `guard=`, and both check: the tool runs only when both say yes. If the second guard refuses, the call still counts, and the error says so. If both guards use one Redis replay store in Python, write its address the same way in both policies: `localhost` and `127.0.0.1` count as two, and the second guard then refuses the call. `sign_tools` with another guard, on a tool that has one, works the same way. So does a signed TypeScript tool that another signed tool calls, when it gets the same arguments and the second argument (the context) of that call. Only when you sign your own tool again for another agent does that agent's list have its guard alone.

Two signed calls count twice. That happens in Python when the signed function is inside a decorator of your own, or the signed toolset is inside a combined or prefixed one, and the outer guard is another one. Sign such a tool in one place. It also happens when the two guards keep the job card's count in two different counters: each counts the call. The Claude hook is a separate step, so give the guard to the hook or to `sign_tools`, never to both: the second check would count the call again.

## Examples

Each example runs offline, with a stand-in model, and shows an allowed call and a refused one:

- `examples/05_integrations/11_agent_framework.py`
- `examples/05_integrations/12_pydantic_ai.py`
- `examples/05_integrations/13_strands.py`
- `examples/05_integrations/14_llama_index.py`
- `examples/05_integrations/15_claude_agent_sdk.py`
- `examples/05_integrations/16_mastra.ts`

## Checking the calls on the receiving side

The service the tool talks to checks each credential with `vouch.guard` (Python) or `Guard` (TypeScript). By default the guard compares the signed resource with the JCS form of the call's arguments, so a call whose arguments changed after signing is refused. With `trust.roots`, a guard accepts any agent whose grant chain starts at a party it trusts.

## Agents that talk over A2A

When one agent calls another over A2A (Agent2Agent), the signed call travels in the message's `metadata`, and the agent's card can carry a credential that shows who stands behind it. Both use one A2A extension, so no A2A object gets a new field. `vouch.integrations.a2a` signs the card, and `vouch.guard.a2a` checks it. [The Vouch Protocol A2A extension](../interop/a2a-extension-v1.md) shows both, with an example you can run.
