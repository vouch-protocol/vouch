# A LangGraph agent and an MCP server, with a Vouch Protocol credential on every call

A company gives its AI agent one permission: read the work calendar, for four hours.

The agent is a LangGraph agent. The calendar is an MCP server. The agent loads the server's tools with `langchain-mcp-adapters`, the way most LangGraph agents use MCP today.

Every tool call the agent makes carries a Vouch Protocol credential. The agent signs it with its own key, and it carries the company's grant. The calendar server checks it before it runs anything, and logs ALLOW or DENY with the reason.

The run makes five calls:

1. Read the work calendar. **ALLOW.**
2. Add an event to the work calendar. **DENY**: the grant covers reading only.
3. Read the personal calendar. **DENY**: the grant covers the work calendar only.
4. Send the first call again, word for word. **DENY**: a credential works once.
5. The company revokes the grant, then the agent reads the work calendar. **DENY**: the grant is revoked.

It needs no API key. A scripted stand-in model makes the same calls every time. A flag swaps in a real model.

Nothing is hosted. The company and the agent are both `did:key` identities, and every check runs on your machine.

## Run it

You need Python 3.10 or newer. Everything installs from PyPI into its own virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python run_demo.py
```

It sets everything up in a new temporary folder and prints its path, so you can look at the files afterwards. To choose the folder, add `--dir PATH` (an empty or new folder). Your own `~/.vouch` is never read or written.

`transcript.txt` is what a run printed.

To run the tests:

```bash
pytest test_demo.py
```

### With a real model

```bash
pip install langchain-openai
export OPENAI_API_KEY=...
python run_demo.py --model openai:gpt-4o-mini
```

Or `pip install langchain-anthropic`, set `ANTHROPIC_API_KEY`, and pass `--model anthropic:<model name>`. A real model picks its own calls, so the run can differ from the scripted one. The server checks each call the same way.

## What the output means

```
Demo folder: /tmp/vouch-langgraph-mcp-...
  company  did:key:z6Mk...  (the calendar server trusts it)
  agent    did:key:z6Mk...
  grant    the company lets the agent read_events on calendar/work, until ...
```

The setup step made two identities and one grant. The company signed the grant. It names the agent, says what the agent may do, and says until when.

```
The agent loaded the calendar tools: read_events, add_event.
```

The agent asked the server for its tools. Each tool's listing also says what to sign for a call to it (more on that below).

```
[1] The model calls read_events(calendar='work')
    calendar server: ALLOW
```

The model chose a tool and its arguments. The agent signed that exact call and sent it. The server checked the credential and ran the tool. The events below the line are the tool's answer.

```
[2] The model calls add_event(calendar='work', title='Team lunch Thu 12:30')
    calendar server: DENY   outside the grant: it covers read_events, not add_event
```

The agent signed this call too, exactly as the model made it. The server compared it with the grant inside the credential and refused. The tool never ran. The model gets the refusal as the tool's answer, so it can tell you why.

```
[3] The model calls read_events(calendar='personal')
    calendar server: DENY   outside the grant: it covers calendar/work, not calendar/personal
```

The right tool this time, on a calendar the grant does not cover.

```
[4] Someone copies the first call that worked off the wire and sends it again,
    credential and all: read_events(calendar='work')
    calendar server: DENY   credential already used
```

This is not the agent. It is someone who captured call 1 and sent it again. The credential is genuine, but the server remembers every credential it has accepted, and each one works once. Each one is also good for one minute only.

```
The company revokes the agent's grant: ...
[5] The model calls read_events(calendar='work')
    calendar server: DENY   grant revoked
```

The company set the grant's bit on its revocation list (a W3C Bitstring Status List), signed the list again and published it. The agent's next call is signed correctly and covered by the grant, but the server reads the list and refuses.

```
The calendar server's own log (server/calendar.log):
  ...  ALLOW  read_events  calendar/work      signed by did:key:z6Mk... under the grant
  ...  DENY   add_event    calendar/work      outside the grant: it covers read_events, not add_event
```

The same five decisions, as the server wrote them. The lines above came from the agent's side. These come from the server.

## How the credential travels with the call

The credential goes in the MCP request's `_meta` field, under the key `com.vouch-protocol/credential`. `_meta` is the place MCP sets aside for data about a request, next to its arguments.

So the model never sees the credential and never chooses it:

- It is not a tool argument, so it is not in the tool schema the model is shown. The model sees `read_events(calendar)` and nothing more.
- The model's arguments cannot reach `_meta`. Only the agent's code puts anything there.
- It is not in any tool result.

Why not the other two options?

- **A tool argument** (`credential: str`) would put it in front of the model. The model would have to copy it into every call, and it could leave it out or change it.
- **A transport header** works for HTTP, but an MCP server over stdio has no headers. `_meta` works on every transport.

On the agent side, `langchain-mcp-adapters` has tool interceptors: code that runs around every tool call. In version 0.3 an interceptor can change a call's name, arguments and HTTP headers, but has no field for `_meta`. So ours signs the call and then sends it on the MCP session itself, with `_meta` filled in.

The agent also needs to know what to sign. The intent a credential carries is three fields: the action, the target and the resource. Here they are the tool name, `calendar`, and `calendar/<which calendar>`. The server publishes this in each tool's listing, under `com.vouch-protocol/intent`, as a template such as `calendar/{calendar}`. The agent fills it in from the call's arguments, and so does the server. If the two ever disagree, the call is refused.

## What the server checks

For every call, before the tool runs (`server_checks.py`):

1. A credential came with the call.
2. It acts under a grant, and the grant was issued by a company this server trusts.
3. The grant covers this exact tool and resource.
4. The company has not revoked the grant.
5. Full verification, by Vouch Protocol's MCP guard (`vouch.mcp.ToolGuard`): the agent is one this server knows, the credential is for this exact call, the server's own rules allow it, the agent's signature and the company's signature on the grant are valid, the chain from the company to the agent holds, the credential is fresh, and it has not been used before.

Steps 2 to 4 read the credential before it is verified. They can only refuse, and they say why in plain words. Only step 5 lets a call through.

## The files

- `run_demo.py`: the one command. It sets up, starts the server, runs the agent, replays a call, revokes the grant and prints the server's log.
- `setup_demo.py`: makes the company, the agent, the grant, the revocation list and the server's settings, each in a folder of its own. It also has the company's `revoke_agent`.
- `agent.py`: the LangGraph agent. A model node and a tool node, the usual loop, plus the scripted stand-in model.
- `agent_signing.py`: the agent side. `SignEachCall`, the interceptor that signs each call and puts the credential in `_meta`.
- `calendar_server.py`: the MCP server, with `read_events` and `add_event`.
- `server_checks.py`: the server side. `CallGate`, which checks each call's credential before the tool runs.
- `test_demo.py`: runs the scripted flow and checks the five decisions. It also checks that the server refuses a call with no credential, one signed without a grant, one under a grant from someone other than the company, and one under a forged company grant.

## Add it to your own agent and server

In your LangGraph agent, where you load the MCP tools:

```python
from agent_signing import SignEachCall

signing = SignEachCall(session, signer=agent_signer, grant=grant)
tools = await load_mcp_tools(session, tool_interceptors=[signing])
```

The rest of your graph stays as it is. `agent_signer` is a `vouch.Signer` holding the agent's key, and `grant` is the grant the company gave the agent.

In your MCP server, make a gate once, register each tool through it in place of `@mcp.tool()`, and give the tool a `ctx: Context` parameter (that is where the credential arrives):

```python
from server_checks import CallGate

gate = CallGate.from_env()

@gate.tool(mcp, resource="calendar/{calendar}")
def read_events(calendar: str, ctx: Context) -> str:
    ...
```

The gate reads the same settings as `vouch.mcp`: `VOUCH_RULES`, `VOUCH_TRUSTED_ISSUERS`, `VOUCH_TRUSTED_ROOTS` and `VOUCH_TARGET`. `setup_demo.py` shows a full set.

The agent here signs every call and leaves every decision to the server, so you can watch the server make it. If you would rather the agent stop such calls itself, before they are sent, sign with `signer.sign(intent, parent_credential=grant)`: the signer then refuses anything the grant does not cover. The server's answer stays the same either way.

## How it maps to a real deployment

**Where the keys live.** The company's key stays with the company, in a KMS or a hardware key, and signs grants. The agent's key stays with the agent's runtime: a keystore with a passphrase, a KMS, or the signing sidecar (`vouch sidecar`). The model never holds a key. In this demo both live in one folder, as throwaway keys, so it runs on one machine.

**The grant.** The company issues it with `vouch delegate` or `vouch.delegate()` and hands it to the agent. A grant is a signed statement, so it can travel in the clear. Keep it short-lived, and issue a new one when it runs out.

**How the server learns the company's key.** The server operator decides to trust the company, once, by its DID in `VOUCH_TRUSTED_ROOTS`. A `did:key` DID is the public key itself, so nothing is fetched. A `did:web` DID points at a document on the company's own domain, which the server fetches. Either way, the server checks the company's signature on every grant.

**Which agents the server serves.** The server's rules file (`VOUCH_RULES`) names each agent and what the server will ever let it call. `VOUCH_TRUSTED_ISSUERS` lists the same agents. The grant then narrows what each agent may do for its company.

**Revocation.** The company serves its signed revocation list at the https URL each grant points to. The server fetches it there. In this demo the URL (`https://company.example/status/agents`) is a placeholder, and the server reads the list from a local file instead (`STATUS_LIST_URL` and `STATUS_LIST_FILE`). Drop those two settings in a real deployment.

**Replay.** The server remembers each credential it accepts, for as long as the credential is valid. A credential is good for one call, within one minute.
