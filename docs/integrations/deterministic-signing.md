# Deterministic signing for agent tool calls

> Wrap a tool once. Every call is signed before it runs. The model never has to
> remember to sign.

## The problem with the old integrations

Every framework adapter used to ship a *"make a token"* tool - `sign_request`
(CrewAI), `VouchSignerTool` (LangChain), `sign_action` (AutoGen),
`sign_with_vouch` (AutoGPT), and so on. You added it to the agent's tool list
and then wrote a paragraph of prose asking the LLM to call it before every
sensitive action and to thread the returned token onward.

That makes security depend on a cooperative model. If the LLM forgets,
paraphrases, or hallucinates a token, **nothing is signed and nothing fails
loudly**. Signing should not be the model's job.

## The fix: sign in code, deterministically

`vouch.autosign` signs the call in Python, *before* the tool body runs. There is
nothing for the model to remember. Three tiers, smallest effort first.

### Tier 1 - `sign_tools([...])` (one line)

```python
from vouch import sign_tools         # or: from vouch.integrations.crewai import sign_tools

agent = Agent(role=..., goal=..., tools=sign_tools([charge_invoice, send_email]))
```

### Tier 2 - `@signed` (one decorator)

```python
from vouch import signed

@signed(action="charge", target="api.payments.example.com")
def charge_invoice(invoice_id, amount):
    ...
```

### Tier 3 - `autosign()` (near-zero, framework-wide)

```python
import vouch.integrations.crewai as vc
vc.autosign()                         # every @tool defined afterward is signed

@tool("Charge Invoice")               # signed transparently
def charge_invoice(...): ...
```

## From zero to signed in one command

```bash
vouch init --yes              # provision an identity, no prompts
```

`vouch init` provisions an identity and persists it to the keystore. With
`--yes` (or any non-interactive shell - CI, pipes) it never stops to prompt for
a passphrase, and it prints the one line to wire it in:

```python
from vouch import sign_tools
agent.tools = sign_tools([your_tool, another_tool])
```

That's the whole setup: identity is resolved automatically from the keystore (see
below), so no environment variables or key plumbing are needed in agent code.

## Identity is resolved automatically

You set identity up once with `vouch init`, or point `VOUCH_KEY` at a key (and
`VOUCH_DID` at the identity it signs as). `vouch.autosign.resolve_signer()` then
finds it in this order:

1. an explicit `signer=` argument,
2. the key `VOUCH_KEY` names (a key file, `keyring:<did>`, `kms:aws:<key>`,
   `kms:gcp:<key version>`, the key itself, or `ephemeral` for a throwaway key
   that is logged loudly),
3. the on-disk keystore at `~/.vouch/keys`: the only saved identity, or the one `VOUCH_DID` names. With several saved and none named, the call is refused with a list of them.

If no identity is found, calls run **unsigned** with a warning rather than
crashing the agent - fail-open on availability, never silent on security.
A key that is only meant for tests is always explicit now: nothing makes up an
identity unless you ask for `VOUCH_KEY=ephemeral`.

When an identity is saved but cannot be used (several saved and `VOUCH_DID` names
none, a locked identity with no `VOUCH_KEY_PASSPHRASE` set, or a damaged file),
`sign_tools` signs nothing and logs the reason. Ask for it in code with
`vouch.autosign.identity_problem()`, which returns the sentence to show the person
running the agent ("no identity is saved: run `vouch init`" when there is none), or
`None` when an identity was found:

```python
from vouch.autosign import identity_problem

problem = identity_problem()
if problem:
    print(problem)
```

`current_credential()` is `None` after a call that could not be signed, so an
earlier credential is never mistaken for this call's.

`sign_tools` signs sync and async tools alike, and an `async def` tool stays async.
Each call is signed under the tool's own name, for its own arguments, whether
they arrive by position or by keyword.

## Getting the signed credential

The credential signed for the most recent call is published on a context
variable, so the receiving side (or your HTTP layer) can pick it up without the
tool body threading it through:

```python
from vouch import current_credential
from vouch.autosign import current_token_header

cred = current_credential()                       # the VC dict
headers = current_token_header()                  # {"Vouch-Credential": "<json>"}
```

Verify it on the receiving end in one line - the counterpart to `sign_tools()`:

```python
import vouch

ok, passport = vouch.verify(cred)                 # auto-resolves the issuer key
ok, passport = vouch.verify(cred, public_key=k)   # or offline, with a known key
ok, passport = vouch.verify()                      # or just verify the last signed call
```

`vouch.verify` finds the issuer's key from its DID automatically (offline for a
`did:key`, from its DID document for a `did:web`); pass `public_key=` to check
against a key you already hold (it is used as it is, so you decide whether to
trust it, and it is not checked against a `did:web` document), or `credential=None` to verify whatever was most
recently signed in this context. A verifier accepts each credential once, so a
second `vouch.verify` of the same credential returns `(False, None)`. In a demo,
pass `replay_store=False` to check it again.

For a tool signed by `sign_tools` in LangChain or LangGraph,
`current_credential()` also holds the credential right after `tool.invoke(...)`
or `await tool.ainvoke(...)`. Inside an agent or a graph, the framework runs each
tool in a copy of the caller's context, so `current_credential()` there stays
`None` after the call. Pass `on_signed=` to `sign_tools` to receive each credential
as it is signed:

```python
seen = []
tools = sign_tools([search, fetch_page], on_signed=seen.append)
```

A tool can also opt in to *seeing* its own credential by declaring a
`vouch_credential` keyword - the wrapper injects it automatically:

```python
@signed
def charge_invoice(invoice_id, amount, vouch_credential=None):
    ...   # vouch_credential is the signed VC for this call
```

## Delegation: principal → agent in one line

A human (or supervisor agent) grants a worker narrow authority; the worker's
every signed action is automatically chained under that grant, and the protocol
enforces that a worker can only *narrow* the authority, never widen it
(Specification §9.3).

```python
import vouch

# The principal delegates, once:
grant = vouch.delegate(
    action="charge", target="api.payments.example.com",
    resource="invoices", to=agent_did, signer=principal_signer,
)

# The agent's tools are chained under the grant, once:
# Name the action, the target and what each call acts on. The resource sits
# under the grant's resource and is filled from the call's own arguments.
agent.tools = vouch.sign_tools(
    [charge_invoice], parent=grant,
    action="charge", target="api.payments.example.com",
    resource="invoices/{invoice_id}",
)
```

Now every call the agent makes carries the delegation chain back to the
principal. Each call is signed for its own arguments, never for the whole grant:
name what a call acts on with a template such as `resource="invoices/{invoice_id}"`.
A call that tries to act outside the grant (a tool named `refund` when the grant
covers `charge`, or `resource="payroll"` when the grant was `"invoices"`) is not
run. `sign_tools` raises `SigningRefusedError`, and no widened credential is ever
minted. Leave out `resource=` and the call's resource defaults to its first argument,
which does not sit under the grant, so `sign_tools` raises `SigningRefusedError` there too.
Inside LangChain's `create_agent`, the refusal raises out of `agent.invoke` and
`agent.ainvoke`. It is not handed back to the model as a tool error, so catch it
around the invoke call. `parent=` works on `sign_tools`,
`@signed`, and `sign_intent` alike. See `examples/05_integrations/04_delegation.py`.

You can also leave the agent's code as it is. Save the grant in a file and start the agent with
`VOUCH_GRANT=grant.json`. Every call it signs is then signed under that grant, by the same rules.

## Server side: one guard

The production counterpart to `sign_tools()`. Instead of hand-writing header
parsing + `verify` + 401 in every endpoint, write a policy that says who may call
and what they may do, and put one guard in front of the service.

`vouch-policy.json` (`vouch policy init --root yourcompany.com` writes one, `vouch
policy check` lists its problems):

```json
{
  "version": 1,
  "target": "api.example.com",
  "trust": { "issuers": ["did:key:z6Mk..."] },
  "rules": [
    { "did": "did:key:z6Mk...", "allow": [{ "action": "charge", "resource": "invoices/*" }] }
  ]
}
```

Then, in FastAPI (`pip install "vouch-protocol[fastapi]"`):

```python
from typing import Annotated, Any

from fastapi import Depends, FastAPI
from vouch.guard.fastapi import RouteGuard

app = FastAPI()
route_guard = RouteGuard()      # ./vouch-policy.json, or the file VOUCH_POLICY names

@app.get("/invoices/{invoice_id}")
async def charge(passport: Annotated[Any, Depends(route_guard(action="charge"))]):
    return {"agent": passport.iss}      # rejects unsigned and untrusted callers
```

The caller signs a credential for exactly this request and sends it in the
`Vouch-Credential` header:

```python
import json

from vouch.autosign import resolve_signer

signer = resolve_signer()
credential = signer.sign(
    action="charge", target="api.example.com", resource="http://localhost:8000/invoices/42"
)
headers = {"Vouch-Credential": json.dumps(credential)}
```

A POST, PUT or PATCH credential binds the request body too (and a DELETE does when it has a body): sign for
`vouch.guard.http_resource("POST", url, body_bytes)`. The guard will not be built
without a policy, and the policy says who may call under `trust`: `issuers`
(checked offline for a `did:key`, from the DID document for a `did:web`), pinned
`keys`, delegation `roots`, or `allowAnyIssuer` for a deliberately open endpoint.
`target` binds the guard to one service, so only credentials signed for it pass.

The guard reads the credential, verifies it, checks it names this call, and applies
the rules. It answers 401 (missing or invalid), 403 (not allowed) or 503 (a check
could not be made) before your handler runs. The same engine sits behind every
adapter, so a plain function, an MCP server, the Hasura webhook, an A2A card and an
OpenAI tool call all take the same guard:

```python
from vouch.guard import Guard, Refused, require

guard = Guard()

@require(guard, resource="{invoice_id}")
def charge(invoice_id: str):
    ...

try:
    charge("invoices/42", credential=incoming_credential)
except Refused as refusal:
    reject(refusal.decision.reason)
```

A credential is single use. A guard remembers each credential it accepts, so a
second use is refused with `credential already used`. By default that memory is
one store per process, shared by every guard in it. With several workers, set
`VOUCH_REPLAY_STORE=redis://...` (or `network.replayStore` in the policy), or pass
`replay_store=RedisNonceTracker(...)` from `vouch.replay`.

## Runtime protection for the tools you grant

The old all-in-one wrapper that signed every call, kept a local allow list and wrote
an audit trail is gone. Its three jobs are now three plain pieces. Sign with
`sign_tools([...])`. Let the receiving side decide with a guard and its rules. Keep
the audit trail with `vouch.accountability.audit_trail.AuditTrail`.

## Coverage

Deterministic signing is wired into every agent-tool integration. `autosign()`
exists only where a framework exposes a single global tool-decorator to patch;
for frameworks whose tools are plain functions, `sign_tools([...])` is the
equivalent one-liner.

| Integration | `sign_tools` | `@signed` | `autosign()` | why |
| --- | --- | --- | --- | --- |
| CrewAI | ✅ | ✅ | ✅ | patches `crewai.tools.tool` |
| LangChain | ✅ (sync and async) | ✅ | ✅ | patches `langchain[_core].tools.tool` |
| AutoGPT | ✅ | ✅ | ✅ | patches `autogpt.command_decorator.command` |
| AutoGen | ✅ | ✅ | ✅ | patches `autogen.register_function` |
| Vertex AI | ✅ | ✅ | - | tools are plain functions; no decorator |
| Google (Vertex Agent Builder) | ✅ | ✅ | - | tools are plain functions; no decorator |
| Google ADK | ✅ (`protect_tools`) | - | - | tools are plain functions; no decorator |
| OpenAI Agents SDK | ✅ | ✅ (`function_tool(signed_tool(fn))`) | - | tools are plain functions |

The old LLM-driven "mint a token" tools (`sign_request`, `VouchSignerTool`,
`sign_action`, `sign_with_vouch`, `VertexAISigner`, …) have been **removed** -
they were never depended on, and deterministic signing replaces them entirely.

Verify-side and non-tool-call integrations (the guard, the MCP server, the
Hasura webhook, n8n, Streamlit) consume these credentials rather than producing
them. For a protected MCP server, the client sends each credential in the MCP
request's `_meta` under `com.vouch-protocol/credential`; in LangChain and
LangGraph, `SignEachCall(session, target=...)` does that for every tool call, or
`SignEachCall(connections=...)` with `MultiServerMCPClient`. It needs
`langchain-mcp-adapters>=0.3,<0.4`, and its `target=` and `resource=` must match
the server policy's `target` and the tool's `resource=` template, which the server
shows in the tool's description (`use_published_resource=True` takes it from there,
for a server you trust to describe its own tools). See
`claude-skill/skills/vouch-protocol/reference/integrations.md`.
