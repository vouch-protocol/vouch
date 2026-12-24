# Vectors for OpenAI tool calls and Hasura

Two callers that do not speak MCP: an OpenAI model that asks for a function, and
the Hasura GraphQL engine that asks its webhook who is calling. These cases say
which call each one is, and what the guard says to it. The Python guard
(`vouch/guard/openai.py` and `vouch/guard/hasura.py`) made them:

```
PYTHONPATH=. python test-vectors/other-calls/generate.py          # write them
PYTHONPATH=. python test-vectors/other-calls/generate.py --check  # are they up to date?
```

Python runs them with `pytest tests/test_guard_extra_vectors.py -k other`.

`policy`, `credential`, `now`, `store`, `expect`, `replay`, `asked` and
`freeNote` are what they are in `guard-decision`. `notYet` names the SDKs that do
not give this answer yet: report the case as left out there. Such a case has only
`allowed`, `reason` and `detail` in its `expect`.

## openai

| Member | What it is |
|---|---|
| `toolCall` | The tool call, as the OpenAI library gives it. |
| `resource` | The template that says what a call acts on. Null: all of its arguments. |
| `amount` | The argument that holds what a call spends. Null: nothing is compared. |
| `call` | The call the guard checks: `action`, `resource`, and `amount` when one is compared. An `amount` that is null stands for something that is no number, so the call is refused. |
| `arguments` | What the function gets. Null, and `call` with it: no function may run. |

The model writes the arguments as text. Text that is no JSON is the one argument
`_raw`. JSON that names a thing twice, or holds a number or a letter that not
every program reads alike, is refused. An argument called `credential` is taken
out: it is not signed for, and the function does not get it.

`noFunction` has tool calls with no name for a function. Each is refused, for any
credential.

## hasura

| Member | What it is |
|---|---|
| `resource` | What the webhook says its agents sign for. |
| `header` | The name of the header with the credential. |
| `headers` | Every header line of the request, in order. |
| `roles` | Which signer has which role, or null. See below. |
| `status`, `body` | What the webhook answers: 200 and the session variables, or 401 and the reason. |

A request with two such headers is refused, whatever they hold.

## sessions

The session variables for a credential that was verified. `passport` is given as
JSON text, since `5` and `5.0` give two digests.

`X-Hasura-Vouch-Intent` is the first 16 letters of the SHA-256, in small hex, of
the intent as Python's `json.dumps(intent, sort_keys=True)` writes it.

`roles` may have `didRoles` (a DID and its role), `orgRoles` (a DID or a domain),
`orgPrefixRoles` (the start of a DID, up to a whole part), `defaultRole` and
`delegatedRole`. The first three are lists, and the first entry that fits counts.
Without a role by DID, an agent that acts under a grant has `delegatedRole`.
