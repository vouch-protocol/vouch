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
2. the key `VOUCH_KEY` names (a key file, `kms:aws:<key>`,
   `kms:gcp:<key version>`, the key itself, or `ephemeral` for a throwaway key
   that is logged loudly),
3. the on-disk keystore at `~/.vouch/keys`: the only saved identity, or the one `VOUCH_DID` names. With several saved and none named, the call is refused with a list of them.

A call that cannot be signed does **not run**. It raises
`vouch.autosign.SigningRefusedError` before the function body starts, and the message
says what to do. With no identity saved, it reads:

```text
search was not run: there is no identity to sign it (no identity is saved: run `vouch init`)
```

The same happens when the identity is locked and `VOUCH_KEY_PASSPHRASE` is not
set, when it is damaged, when several are saved and `VOUCH_DID` names none, and
when `VOUCH_KEY` holds a broken key. Then the message says the call could not be
signed, and why. When the signer itself fails, or looking for the identity
fails, the message says the call cannot be signed, and gives the error. After
a look that failed, every call gets that same message until the next look,
two seconds later. This
holds for `@signed`, `sign_tools` and every framework helper, LangChain MCP's
`SignEachCall` included. A generator tool is refused when it is called, so
none of its body runs. Put `@signed` directly on the function, under your
other decorators, so it signs the arguments the function gets and nothing
runs before the call is signed. On the outside of a decorator that passes
every argument on, such as `functools.lru_cache`, pydantic's
`validate_call`, a retry or a tracing decorator, `@signed` reads the
arguments the way the function inside names them. Arguments passed by
keyword sign what the caller passes. The function gets the same values
unless a decorator between them changes or converts them, as a validation
decorator such as pydantic's `validate_call` does. To sign what the
function gets, put `@signed` directly on it. Arguments passed by position
sign what the function gets only when `@signed` sits directly on the
function, or the decorator around it keeps the function's signature, as
`functools.lru_cache` does. Through a decorator that takes `*args`, pass
the arguments by name: a call that passes them by position is refused, with
a grant or without, and the message says to pass them by name or to put
`@signed` on the function. A method gets `self` by position, so when what
it signs comes from its arguments, a method signed outside such a decorator
refuses every call, and the message says to put the signing directly on the
method. OpenAI's `signed_tool` and the Google ADK integrator sign every call
from its arguments. A decorator that takes other
arguments by name of its own is read the way the caller passes them. When Python cannot read a function's arguments at all
and what is signed comes from them, it stops with an error when the
function is wrapped.

The helpers that answer the model with a refusal (Pydantic AI, LlamaIndex,
Agent Framework, Strands, the Claude Agent SDK, an OpenAI `FunctionTool`)
still do, so the model reads that the tool did not run. A function you signed
yourself with `@signed` keeps signing for itself inside them: a helper given
no settings of its own leaves it as it is, so it signs exactly the arguments
it gets. Its refusal is an error from inside the tool, and with their default
settings the frameworks report it like this:

- Pydantic AI stops the run with `SigningRefusedError`.
- A LlamaIndex agent gives the model the message as an error result.
- Agent Framework gives the model "Error: Function failed." Turn on
  `include_detailed_errors` in its function invocation settings to pass the
  message on.
- An OpenAI Agents SDK `FunctionTool` gives the model "An error occurred
  while running the tool." Give `function_tool` a `failure_error_function`
  to pass the message on.
- Strands gives the model "Error: SigningRefusedError - " and the message.
- The Claude Agent SDK gives the model the message as an error result.

A refusal from inside a tool's body, such as a tool that calls another signed
function outside its grant, comes out the same way.

### With no identity saved, it asks once

When no identity is saved at all and you run the program yourself at a
terminal, the first signed call asks you, on the terminal:

```text
No Vouch Protocol identity is saved on this computer, so pay can't be signed. Create one now and carry on? [y/N]
```

- Type `y`: the identity is made right there, the way `vouch init` makes it
  without questions: in files only you can read, locked with
  `VOUCH_KEY_PASSPHRASE` when that is set. A short note says its DID, where it
  is saved and which files to back up. The call then signs and runs, and
  later calls sign too.
- Press Enter alone, type anything else, end the input, or give no answer
  within 60 seconds: the call is refused as before. So is a call whose
  identity could not be saved, and the note says why. The program never
  asks again until it restarts.
- Press Ctrl-C: the program stops, as it always does, and the call does
  not run.
- A call that comes while the question is open is refused at once.
- An async call asks from a thread of its own, so the event loop keeps
  running while you decide.
- To type a passphrase, run `vouch init` first, and the question never
  comes.

It asks only when a person can answer: standard input and standard error are
both a terminal, the program runs in the terminal's foreground (not a job
sent to the background with `&`), the terminal reads whole lines (a
full-screen program that reads each key itself is not asked), and `CI` is not
set. Anything typed before the question appears is thrown away, so an early
`y` does not answer it, and a line typed after the 60 seconds never answers
it either. It never asks under a grant, from a signal handler, from a call
made while the identity is being looked for, or from a call that would stop
an event loop by waiting: a sync call made under asyncio, trio or another
loop that runs coroutines, from a Tk callback, or while a Qt event loop
runs. It never asks when an identity is saved but can't be used (locked,
damaged, or several saved and none named) or when `VOUCH_KEY` or `VOUCH_DID`
is set: a new identity would hide that problem.
The question goes to the terminal and never into the refusal, so a model
that reads the refusal can't answer it. It is not asked on Windows or in a
Jupyter notebook, where there is no terminal to wait on, or in a container
(Docker, Podman, Kubernetes), where nobody may be typing at the terminal: run
`vouch init` there.

If the admin account let calls run unsigned (below) and you answer no, the
call runs unsigned.

### Letting calls run unsigned is the admin's choice

Refusing is the default. Only your computer's admin account can turn it on:
`vouch unsigned run` prints the one line to run with `sudo`. No code argument
and no environment variable turns it on.

```bash
vouch unsigned          # prints refuse or run, and where the choice is kept
vouch unsigned run      # prints the line that turns it on, to run with sudo
vouch unsigned refuse   # prints the line that turns it off again
```

None of the three changes anything itself. The choice is the file
`/etc/vouch/unsigned-calls/<your user name>`, which holds the one word `run`.
Your user name is the one the kernel and your system's user list give, so
`VOUCH_DIR`, `HOME` and `USER` do not move it. It is read for programs that
run as your real user in the computer's own user namespace. Elsewhere, such
as in a container with a user namespace of its own, `vouch unsigned` says why
the program cannot use the file there and what to do. The file is used
only when it is a plain file (not a link) that the admin account owns and
that nobody else can change, and when `/etc/vouch` and
`/etc/vouch/unsigned-calls` are folders (not links) that the admin account
owns and that nobody else can change.
When the file is missing, calls are refused. When it is there but cannot be
used, calls are refused, and a warning says why. While the file or one of the
folders is a link, or someone else can change it, `vouch unsigned run` and
`vouch unsigned refuse` say so and print no line. On Windows such calls are
always refused.

The file only covers a call that has no identity or no working signer to sign
it. A call under a grant is still refused, and so is a call refused for its
own arguments, such as a path with a `..` part or an amount below zero.

Once it is on, a signed call that cannot be signed runs with no credential:
`current_credential()` is `None`, and `on_signed` is not called. The log gets
one warning for each kind of reason, for example no identity saved or a signer
that fails, however many calls it covers. A call under a
grant (`parent_credential=` or `VOUCH_GRANT`) is still refused, because a grant needs the
signature to mean anything. Every Python framework helper does the same as
`@signed`. The TypeScript helpers always refuse.

Pass a helper made with `lead.helper(...)` as the `signer`, and each call is
signed under the job card it holds (from 5.1.0). With `guard=`, the order is
fixed: sign, then `on_signed`, then the guard, then the function. If `on_signed`
raises, the call is not counted. If the arguments changed since the call was
signed, the function does not run. A `skip_arguments` name can hold only an
object under a job card: plain data there refuses the call. With no job card,
what you leave out is not signed, so nobody can tell later what it was. See
[a helper under a job card](agent-frameworks.md#a-helper-under-a-job-card).

A key that is only meant for tests is always explicit: nothing makes up an
identity unless you ask for `VOUCH_KEY=ephemeral`.

You do not have to restart a running agent after `vouch init`. While no
identity is saved, the agent looks again at most every two seconds, so a call
made about two seconds after `vouch init` is signed. When looking for the
identity fails with an error (an OS vault that holds the identity's lock
and cannot be read yet, because it is still locked, say), the agent also looks
again two seconds later. Fixed another problem (a locked or damaged
identity, several saved and none named, a `VOUCH_DID` that names none of
them, a broken `VOUCH_KEY`)? Restart the agent and it signs.

Calls never wait for each other while the identity is looked up, and a
reload (`reset_default_signer()`) takes effect on the next call. To switch
identities in a running app, change `VOUCH_KEY` and `VOUCH_DID` together, in
one step, and then call `reset_default_signer()`. A key file that names its
own DID makes that one step: point `VOUCH_KEY` at the new file.

Ask for the reason in code with `vouch.autosign.identity_problem()`, which
returns the sentence to show the person running the agent ("no identity is
saved: run `vouch init`" when there is none), or `None` when an identity was
found. When looking for the identity fails (a keyring that cannot be read
yet, say), it returns "looking for the identity failed (...)", and the next
look comes two seconds later:

```python
from vouch.autosign import identity_problem

problem = identity_problem()
if problem:
    print(problem)
```

`current_credential()` is `None` after a call that could not be signed, so an
earlier credential is never mistaken for this call's.

`sign_tools` signs sync and async tools alike, and an `async def` tool stays async.
Each call is signed under the tool's own name. Arguments that come by keyword
sign what the caller passes, which is what the function gets unless a
decorator between them changes or converts it; by position, they sign what
the function gets when `sign_tools` wraps the function itself, and through a
decorator that takes `*args` such a call is refused.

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
as it is signed. It must be a plain function: nothing awaits it, so an async
one is refused when the tool is made. If it returns a coroutine anyway, the
call is refused, and the coroutine is closed. A task it starts with
`asyncio.create_task` is left to run, and the call runs.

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
    [charge_invoice], parent_credential=grant,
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
around the invoke call. `parent_credential=` works on `sign_tools`,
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
  "trust": {
    "issuers": ["did:key:z6Mk..."],
    "keys": { "did:key:z6Mk...": { "ed25519": "z6Mk...", "mldsa": "u..." } }
  },
  "rules": [
    { "did": "did:key:z6Mk...", "allow": [{ "action": "charge", "resource": "invoices/*" }] }
  ]
}
```

A did:key names only one of the caller's two public keys, so `trust.keys` pins both.
The `ed25519` value is the text after `did:key:`, and the caller prints the other with
`vouch whoami --mldsa-key`.

Then, in FastAPI (`pip install "vouch-protocol[fastapi]"`):

```python
from typing import Annotated, Any

from fastapi import Depends, FastAPI
from vouch.guard.fastapi import RouteGuard

app = FastAPI()
route_guard = RouteGuard()      # ./vouch-policy.json, or the file VOUCH_POLICY names

@app.get("/invoices/{invoice_id}")
async def charge(passport: Annotated[Any, Depends(route_guard(action="charge"))]):
    return {"agent": passport.issuer}      # rejects unsigned and untrusted callers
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
`replay_store=RedisReplayStore(...)` from `vouch.replay`.

A refusal also has a fixed `code` when a credential was already used
(`nonce_replay`), or when a chain of grants is the problem (for example
`scope_exceeds_parent`). Read it from `refusal.code`. It is spelled the same in
every language, so your program can match on it. For your own log,
`refusal.decision.code` has the exact code.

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
