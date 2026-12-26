# MCP tool call vectors

What an agent signs when it calls a tool on a guarded MCP server, or why it
sends nothing. The Python reference (`AgentIdentity.call`) made the file:

```
PYTHONPATH=. python test-vectors/mcp-call/generate.py          # write it
PYTHONPATH=. python test-vectors/mcp-call/generate.py --check  # is it up to date?
```

The keys and the clock are fixed, so a run changes nothing unless Python has
changed.

| Language | Command |
|---|---|
| Python | `pytest tests/test_calling_vectors.py` |

## vector.json

| Member | What it is |
|---|---|
| `now` | The time every credential is signed at. |
| `agentSeed`, `bossSeed` | The Ed25519 seeds (base64) of the agent that calls and of the boss that grants. |
| `agent` | The agent's DID. |
| `validSeconds` | How long each call's credential lasts: 60 seconds. |
| `cases` | The cases. |

Each case is one session with one server. Its `calls` run in order, and what
the session has read about a tool stays read for the calls after it.

### A call

| Member | What it is |
|---|---|
| `pages` | What the server lists when it is asked during this call: a list of pages, each a list of tools as the server writes them (`name`, `inputSchema`, `_meta`). An entry `{"manyTools": n}` stands for n tools named `t0`, `t1`, ..., each of which publishes `{"arguments": "all"}`. |
| `tool` | The tool's name. |
| `arguments` | The call's arguments, as JSON. |
| `argumentsText` | Instead of `arguments`: JSON text that only a lenient reader takes, such as `NaN`, a lone surrogate or a whole number past 64 bits. Read it as Python's `json.loads` reads it, or refuse it. |
| `target` | The target the caller names, or null. |
| `parentCredential` | The grant, or the grant chain, the call is signed under. The boss signed it. |
| `expect` | What happens. See below. |

### What happens

| Member | What it is |
|---|---|
| `listed` | True when Python asked the server for its tools during this call. It asks when the session has not read this tool yet. |
| `sign` | What is signed: `action`, `target`, `resource`, `amount` when there is one, and `validSeconds`. Under a grant it is signed under the call's `parentCredential`. |
| `arguments` | The arguments as they were sent. It is there only when the call was sent. They are sent exactly as they were signed. |
| `refusal` | Why the call was not sent, in Python's words. With `sign` beside it, the call got as far as signing, and signing refused it. |
| `mistake` | A mistake in the call itself: an empty target or tool name, or arguments that are not an object. It is an error in the language, raised before anything else. |

A case with `freeWords` ends its refusal with words from Python's own JSON
library, in brackets. Compare the text before ` (`.

## The order of the checks

Python refuses at the first check that fails, in this order:

1. the call itself: the tool's name, the arguments, the target;
2. the target: the caller's, else the one the grant is for (never `*` or a
   pattern), and never one the server names;
3. the arguments: no argument named `credential`, and every value has one JSON
   form (no NaN, no infinity, no lone surrogate, no whole number outside
   -2**63 to 2**64 - 1);
4. the listing: every page, at most 200 pages and 10,000 tools. The first
   entry a session reads for a tool stays. A tool listed twice with two
   entries, or whose entry changed since the session first read it, is
   refused. The entry must be an object of known keys, version 1, with either
   a `resource` template of 1 to 4096 characters whose fields are arguments of
   the tool, or `"arguments": "all"`. An `amount` must name an argument. A
   `target` must be text, and must be the caller's target;
5. the call against the entry: required arguments, no argument the tool does
   not list (with a template), a template that names none of the call's
   arguments, each field's value (its default when the call leaves it out),
   and that value's form: text, a number or true or false, every character
   one that can be seen, in Unicode NFC and in NFKC;
6. the amount: passed or given a default, and under a grant that caps
   spending, named by the server;
7. filling the template, as `test-vectors/resource-template` fills it, and
   reading the amount: a number from 0 to 2**53 - 1;
8. signing, which refuses a call the grant does not allow.

With `"arguments": "all"`, the resource is the JCS form of all the arguments.
