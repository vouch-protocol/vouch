# @vouch-protocol-official/mcp-guard

This package was called `@vouch-protocol-official/mcp` before release 4.0.

A Vouch-protected MCP server (such as one for your files or GitHub). Change one import and every tool checks a
credential before it acts.

```ts
import { McpServer } from '@vouch-protocol-official/mcp-guard';
// was: import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
```

On the MCP SDK's 2.x line, import it from `/server` instead:

```ts
import { McpServer } from '@vouch-protocol-official/mcp-guard/server';
// was: import { McpServer } from '@modelcontextprotocol/server';
```

Every tool registered on that server is protected. Before a tool body runs, the
call must arrive with a Vouch Credential that verifies, comes from a trusted
issuer, authorises *this exact call*, and passes your policy's rules. Any failure
is refused through the protocol's error path and the body is never entered. The
check comes before the SDK reads the arguments, so a `refine` or a `transform` in
the tool's input schema runs only for a call that passed.

Each short-lived credential is accepted once. A call that is refused for the
wrong issuer, the wrong arguments or your rules leaves the credential usable for
the call it was made for.

This is the receiving side. A signer can decline to mint a credential, but it
cannot stop a client calling some other server. The check has to live where the
work happens.

## Install

```bash
npm install @vouch-protocol-official/mcp-guard @vouch-protocol-official/sdk @modelcontextprotocol/sdk zod
```

Or, on the MCP SDK's 2.x line:

```bash
npm install @vouch-protocol-official/mcp-guard @vouch-protocol-official/sdk @modelcontextprotocol/server zod
```

It depends on `@vouch-protocol-official/sdk` 6.0.0 or newer (the guard engine lives in the SDK, and this package is the MCP adapter over it).

It works with both lines of the MCP TypeScript SDK:

- `@vouch-protocol-official/mcp-guard` runs on `@modelcontextprotocol/sdk` 1.24 and newer on the 1.x line, which speaks MCP up to the 2025-11-25 revision.
- `@vouch-protocol-official/mcp-guard/server` runs on `@modelcontextprotocol/server` 2.x, which speaks the 2026-07-28 revision as well as the older ones.

Install the one your server uses. Your tools, your policy and your callers stay the same on both. In Python, `vouch.guard.mcp` works with both lines of the MCP SDK too.

## On the 2026-07-28 revision

In this revision a call can come with no handshake before it, and a tool can ask
the caller something and get the call sent again with the answer. Each of those
calls is checked on its own, and each needs its own credential, used once. So one
credential never covers two rounds of the same call. `vouch connect` signs every
round for you. A client asking `server/discover` gets the same note on what to sign
as one that sends `initialize`.

A server on `@modelcontextprotocol/server` speaks this revision over stdio when you
serve it this way:

```ts
import { serveStdio } from '@modelcontextprotocol/server/stdio';

serveStdio(() => server);
```

Over HTTP, `createMcpHandler(makeServer)` does the same, where `makeServer` is a
function that builds the server.

Do any work a tool needs in the tool body, where it runs after the call is
checked. Middleware for `tools/call` (`server.server.use('tools/call', ...)`) would
run before the check, so a guarded server does not take it.

## Use

```ts
import { McpServer } from '@vouch-protocol-official/mcp-guard';
import { z } from 'zod';

const server = new McpServer({ name: 'files', version: '1.0.0' });

server.registerTool(
  'read_file',
  {
    inputSchema: { path: z.string() },
    resource: 'reports/{path}',
  },
  async ({ path }: { path: string }) => ({
    content: [{ type: 'text', text: read(path) }],
  }),
);
```

`resource` says what each call acts on, filled in from its arguments, so a grant
for `reports` covers this tool. Clients read the template in the tool's description,
and in its `_meta` under `com.vouch-protocol/intent`. A function of the arguments
works too: it gets them as the client sent them, before the tool's own checks run.
A client cannot read a function, so a tool with one says nothing in `_meta`.
Without `resource`, a credential is for exactly one set of arguments, and the
tool's `_meta` says so: `{"arguments": "all"}`.

The signature covers what the template names and nothing else, so name every
argument that matters: `files/{limit}/{path}`, with the one that may hold a `/`
last. An argument has to be text, a number, or true or false, and a value cannot
lead out of what you wrote in front of it.
A value with a `*` in it is refused, because a rule reads `*` as a pattern for
many names. A tool that takes arguments needs a template that names one: under a
template with no `{name}`, the server still starts, the log shows a template that
works, and every call to that tool is refused.

For a tool that spends, `amount: 'amount'` names the argument that holds the
amount. The credential must then state the same amount, so a spending cap in the
caller's grant holds for what the call really spends. The company sets the cap
when it writes the grant: `vouch delegate ... --max-spend 100`, or
`company.delegate({ ..., maxSpend: 100 })`.

The wrapper adds a `credential` argument to each tool's schema and consumes it
before your function runs, so your function body is unchanged. A client can
send the credential in the request's `_meta` instead, under
`com.vouch-protocol/credential`, which keeps it out of the model-visible
arguments. The guard reads `_meta` first, then the `credential` argument. A call
with neither is refused.

## Configuration

One policy file, `vouch-policy.json`, found from `{ policy }` (a loaded policy, or a file path), then `VOUCH_POLICY`, then `./vouch-policy.json`. It holds `target`, `trust` (issuers, keys, roots), `credential`, `checks` and `rules`. Or pass `{ guard }` with a `Guard` you built.

```ts
import { McpServer } from '@vouch-protocol-official/mcp-guard';

const server = new McpServer({ name: 'files', version: '1.0.0' }, { policy: './vouch-policy.json' });
```

The guard's options (`statusFetch` to supply your own status list fetcher, `replayStore` to share one replay store) go to the `Guard` you pass. Each guard keeps its own in-memory replay store unless you pass one, and a Redis `network.replayStore` in the policy is refused here: pass a store object instead. A server missing what it needs **refuses to start**. It never starts unprotected.

## Refusals

A refusal always carries one of these fixed reasons, never text fetched from a
verifier: `no credential`, `credential not readable`, `untrusted issuer`, `credential does not match
request`, `credential did not verify`, `credential revoked`, `credential
suspended`, `revocation status unavailable`, `credential already used`, `grant
revoked`, `grant suspended`, `grant status unavailable`, plus the rules' own
reasons. A replay store that cannot answer refuses with `credential did not
verify` (detail `replay store unavailable`). When your rules refuse a call before
its credential is checked, the guard still verifies the credential without using
it up. A genuine credential gets the rules' own reason, such as `resource outside
scope`, and a credential that does not verify gets the ordinary refusal for that
failure, so a forged one learns nothing about your rules. The decision log line
shows a digest of the arguments, and for a tool with a `resource` also what the
call acts on.

## Audit trail

The guard records every decision, allowed or refused, before the answer goes back (new in 5.0.0). The file is `vouch-audit.jsonl`, next to your policy file. With rules written in code and no policy file, it is in the current folder.

Each line holds the time, the agent's DID, the tool, what it acts on, the decision, the reason for a refusal, the credential's id and the policy's id (a fingerprint of the policy). It never holds the call's arguments or secrets. A tool with no `resource` shows no "what it acts on", because that would be the arguments. Each line is linked to the one before it, so a changed or missing line shows.

Change it in the policy file:

- `"audit": false` turns it off.
- `"audit": {"file": "logs/audit.jsonl"}` uses that file. A path that is not whole is read from the policy file's folder.
- `"audit": {"required": true}` refuses a call whose entry could not be written, with the reason `audit not written`. A required trail also saves each decision to disk before the answer goes back, which is slower. Without it, each entry is handed to the system, which saves it to disk soon after.

In code, pass `audit` in the server's options: `{ policy, audit: false }`, `{ policy, audit: 'logs/audit.jsonl' }` or `{ policy, audit: { required: true } }`. With a guard you built, set it on the guard instead: `{ guard: new Guard(policy, { audit: false }) }`. Code wins over the policy.

If the default file cannot be written, for example in a read-only container, the server keeps working and warns once. If a file you named cannot be written, the server does not start.

To read it, use the Python command line (`pip install vouch-protocol`): `vouch history <DID>`.

## Large integers

A tool argument that is an integer above 2^53 cannot be verified here. The
signer's canonical form keeps such a number exact, but JavaScript parses it to
the nearest double, so the resource string differs and the call is refused (it
fails closed, never open). Pass large numbers as strings.

## Rules

Rules live in the policy's `rules` section and match the same three fields a credential binds: `action`, `target`, and `resource`.

```json
{
  "version": 1,
  "target": "files",
  "trust": { "issuers": ["did:web:agent.example.com"] },
  "rules": [
    {
      "did": "did:web:agent.example.com",
      "allow": [{ "action": "read_file", "resource": "reports/**" }]
    }
  ]
}
```

A caller with a web address identity (did:web) needs nothing more here. A
caller with a did:key, which `vouch init` makes, signs with two keys, and its
name holds only the first. So pin both under `trust.keys`:

```json
"trust": {
  "issuers": ["did:key:z6Mk..."],
  "keys": { "did:key:z6Mk...": { "ed25519": "z6Mk...", "mldsa": "u..." } }
}
```

The `ed25519` key is the text after `did:key:`. The caller prints the other one
with `vouch whoami --mldsa-key`.

A segment is the text between `/` separators. `*` matches exactly one segment
and never crosses a `/`; `**` matches any number. Resources are normalised
first, so `reports/../etc/passwd` cannot slip through a `reports/**` rule.

That normalisation is lexical and cannot see a symlink, so a server mapping a
resource onto a real path must also confine that path itself.

## Policy limits

A rule can keep part of what it allows closed with `except`:

```json
{ "action": "read_file", "resource": "reports/**", "except": ["reports/private/**"] }
```

A call inside the `except` is refused as `resource outside scope`, whatever other
rules allow. There a call must name a plain path or an https address.

`credential.maxGrantLifetime`, such as `"30d"`, refuses a call when any grant in
its chain lasts longer, or has no end date.

## Resource binding

By default a credential authorises one call with one exact set of arguments:
`intent.resource` is the JCS canonicalisation of the argument object, so
changing any argument changes what the credential is for.

`resource` loosens that to a chosen value, which is what lets a rule glob over
paths or table names. Treat it as a policy decision worth making on purpose.

An argument a call leaves out counts with the tool's default, and the tool gets
that same value. A default worked out anew for each call, such as a new ID, is
filled in after the check instead. So give a fixed default to an argument that
`resource` or `amount` reads, or have callers send it.

When you register the tool, the guard reads its schema. That can run any
function zod calls to describe the schema (a default, catch or prefault
function, a lazy schema, or a getter in an object shape). The SDK may run those
functions too whenever it reads the schema, such as when it lists the tool or,
on the 2.x SDK over HTTP, before a call. So keep them free of side effects. On
the 2.x SDK over HTTP, a tool's `scopeChallenge` runs before the check too, even
for an unsigned call or a tool renamed after the server started. What it returns
can only end the request, so keep it free of side effects as well. Each round
of a tool that asks for more input needs its own credential.

## Job cards

A job card is the one grant an owner signs for a whole job (`vouch job`): what the agent and its helpers are free to do, may do only so many times, and must ask about first. A call under a card is signed for the hash of its arguments, either as the client sends them or with the tool's defaults filled in, as it runs.

The server counts each such call in the card's counter, so the agent and every helper share one set of limits. By default that is the counter folder the card names on this computer (`~/.vouch/jobs/<store id>`, the one `vouch job` makes), which guards in every language share. Pass your own store with `jobStore`, or give it to the `Guard` you build:

```ts
import { MemoryJobStore } from '@vouch-protocol-official/sdk';

const server = new McpServer({ name: 'crm', version: '1.0.0' }, { policy: './vouch-policy.json', jobStore: new MemoryJobStore('st_...') });
```

A call the card does not allow, one over a limit, or one whose value only looks like the allowed one is refused in the card's own words (such as `outside the job card` or `job limit reached`, with a `code` and `help`), and the tool never runs. A refused call uses no slot and no yes. On Windows the folder is made and checked by the same rule as in every other language: it belongs to you, and nobody else may change it. Windows PowerShell, which every Windows has, reads its access list, and a folder others may change is refused with the `icacls` command that fixes it.

When the servers of one job run on different machines, count the job at one vitals service (`vouch vitals --counter`) and give every server a `VitalsJobStore`:

```ts
import { VitalsJobStore } from '@vouch-protocol-official/sdk';

const jobStore = new VitalsJobStore('https://vitals.example', { vitals: 'did:key:z6Mk...', storeId: 'st_...', token: process.env.VOUCH_VITALS_COUNT_TOKEN });
const server = new McpServer({ name: 'crm', version: '1.0.0' }, { policy: './vouch-policy.json', jobStore });
```

Each call is counted there, so the limits hold across every server. Right before the tool runs, the server asks the vitals service once more whether the owner stopped the job. A stopped job, or a vitals service that cannot be reached, refuses the call (`job_stopped` or `job_store_unavailable`), free calls too, and the tool never runs.

A slow vitals service is waited for, not taken for a missing one: when no answer comes in time, the server sends the very same request once more, and the vitals service gives it the same answer and counts it once.

A slot can be used by a call that never runs. This happens when the vitals service counted the call and then the server refused it: no answer came back in time, or the owner stopped the job between the count and the run. A limit of 20 then allows at most 20 runs, and maybe fewer. It is never passed.

## Opting out

```ts
server.registerTool('health', { unprotected: true }, async () => ({
  content: [{ type: 'text', text: 'ok' }],
}));
```

Logs a warning at registration and on every call. Anything reachable without a
credential should be something you are happy for anyone to call.

## Callers in Codex, Claude Code and other AI assistants

Your callers don't sign by hand. One command (from the Python package,
`pip install "vouch-protocol[mcp]"`) stands between their AI assistant and your
server, and signs each call:

```bash
VOUCH_GRANT=grant.json vouch connect https://tools.example.org/mcp
```

It prints the line that adds your server to Codex or to Claude Code.

## How a refusal reaches the client

A refused call throws `VouchRefusedError` (its `.decision` and `.tool` say why), which the MCP protocol reports to the
client with `isError` set. A refusal is never returned as an ordinary value: a
returned object looks like a result, which a model can read straight past, and
an error cannot be mistaken for data.

Reasons are stable strings you can alert on: `no credential`,
`credential not readable`, `credential did not verify`, `untrusted issuer`,
`credential does not match request`, `no matching rule`,
`resource outside scope`, `unknown did`, `invalid resource`, `malformed rules`.

When a credential does not verify, the `help` says which check failed, and for an expired request the signed end
time. When the caller can see the tool in the tool list and a rule does not allow the call, the help says that the
tool exists and the policy does not allow it. A tool the list does not show gets the same answer as one that does
not exist.

From the TypeScript SDK, `agent.call(client, 'read_file', { path: 'q3.txt' }, { target: 'files' })` reads what a
tool says to sign, signs just that, and sends the call. If the call does not fit, nothing is sent and
`CallNotSent` says what to fix.

When a chain of grants is refused, or a credential was already used, the answer can also have a `code`: one fixed word,
such as `nonce_replay`, spelled the same in every language of Vouch Protocol. For your own log, `.decision.code` holds
the exact code.

One structured line goes to stderr per decision:

```
ALLOW  did:key:z6Mk...  read_file  reports/q3.txt args=sha256:8eaed9be67cd4415
DENY   did:key:z6Mk...  sha256:c9f8123bd2726fc2  sha256:01bfcb1bdc4d00ce args=sha256:4517fe3264c7cc74  resource outside scope
```

On a refused call, the tool name and the resource are the caller's own words,
so the line shows a short digest of each (`sha256:c9f8123bd2726fc2` is
`read_file`, `sha256:01bfcb1bdc4d00ce` is `secrets/keys.txt`). The digest of
the arguments comes after the path's. An issuer your policy names is shown as
written.

## A note on typing

The SDK's `registerTool` is overloaded and generic, so an override that narrowed
it would not be assignable to the base class. The 2.x line has no `tool()`, so
the guarded server from `/server` has none either. The config object is typed by
`VouchToolConfig`, and tool callbacks take their argument type from an
annotation, as the example shows. Everything else passes through to the SDK
unchanged.

## Which workspace a call came from

If your agents run in workspaces with certificates of their own (SPIFFE), the server can check that each
call comes from the right one. Give it two files: which agent runs in which workspace, and the authority that
signs the certificates. `peerCertificate` is for the root entry, `@vouch-protocol-official/mcp-guard`, on
`@modelcontextprotocol/sdk` 1.x, where each request comes with its TLS connection.

```ts
import { McpServer } from '@vouch-protocol-official/mcp-guard';
import { Guard, PeerSpiffe, SpiffeBindings } from '@vouch-protocol-official/sdk';

const guard = new Guard(undefined, { spiffe: new SpiffeBindings('bindings.json') });
const peerCertificate = new PeerSpiffe({ bundles: { 'example.org': 'workspaces-ca.pem' } });
const server = new McpServer({ name: 'files', version: '1.0.0' }, { guard, peerCertificate });
```

`vouch bind alice.pem`, run where the agent's identity is, writes `bindings.json`. The file is read again at
every call.

Serve it with `https.createServer({ key, cert, ca, requestCert: true })`. Make a server and a
`StreamableHTTPServerTransport` for each request, with one `guard` for them all: a server of the MCP SDK holds
one connection at a time. [The guide](https://github.com/vouch-protocol/vouch/blob/main/docs/spiffe-bridge.md)
has a whole server to copy.

A call signed for one workspace and sent from another is refused. A call over stdio has no certificate, so it
is refused too. If something is missing in the setup, the log says once what to add.

## Not using `McpServer`?

`guardServer(server, { guard })` applies the same checks to a server this package did not
construct: an SDK `McpServer` or a low-level `Server`, from either line (import it from
`/server` on the 2.x line). It cannot add a `credential` parameter to a schema it does not own,
so the tool has to accept one already, or the client sends it in `_meta`. Say what its tools act
on with `guardServer(server, { guard, resource: { read_report: 'reports/{path}' } })`. Prefer `McpServer` where you can: a
wrapper someone has to remember to apply is a wrapper someone will forget.

## Related

- `examples/mcp_server_ts/` in the repository, a working filesystem server.
- The Python equivalent is `vouch.guard.mcp.FastMCP` in `vouch-protocol[mcp]`.
- `test-vectors/policy-rules/` is the cross-language contract the rules matcher meets in both implementations.

Apache-2.0.
