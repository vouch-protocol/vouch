# @vouch-protocol-official/mcp-guard

This package was called `@vouch-protocol-official/mcp` before release 4.0.

A Vouch-protected MCP server. Change one import and every tool checks a
credential before it acts.

```ts
import { McpServer } from '@vouch-protocol-official/mcp-guard';
// was: import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
```

Every tool registered on that server is protected. Before a tool body runs, the
call must arrive with a Vouch Credential that verifies, comes from a trusted
issuer, authorises *this exact call*, and passes your policy's rules. Any failure
is refused through the protocol's error path and the body is never entered.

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

It depends on `@vouch-protocol-official/sdk` 5.4 or newer (the guard engine lives in the SDK, and this package is the MCP adapter over it).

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
works too. Without `resource`, a credential is for exactly one set of arguments.

The signature covers what the template names and nothing else, so name every
argument that matters: `files/{limit}/{path}`, with the one that may hold a `/`
last. An argument has to be text, a number, or true or false, and a value cannot
lead out of what you wrote in front of it.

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

A segment is the text between `/` separators. `*` matches exactly one segment
and never crosses a `/`; `**` matches any number. Resources are normalised
first, so `reports/../etc/passwd` cannot slip through a `reports/**` rule.

That normalisation is lexical and cannot see a symlink, so a server mapping a
resource onto a real path must also confine that path itself.

## Resource binding

By default a credential authorises one call with one exact set of arguments:
`intent.resource` is the JCS canonicalisation of the argument object, so
changing any argument changes what the credential is for.

`resource` loosens that to a chosen value, which is what lets a rule glob over
paths or table names. Treat it as a policy decision worth making on purpose.

## Opting out

```ts
server.registerTool('health', { unprotected: true }, async () => ({
  content: [{ type: 'text', text: 'ok' }],
}));
```

Logs a warning at registration and on every call. Anything reachable without a
credential should be something you are happy for anyone to call.

## Callers in Codex, Claude Code and other assistants

Your callers don't sign by hand. One command (from the Python package,
`pip install "vouch-protocol[mcp]"`) stands between their assistant and your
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

One structured line goes to stderr per decision:

```
ALLOW  did:key:z6Mk...  read_file  reports/q3.txt
DENY   did:key:z6Mk...  read_file  secrets/keys.txt  resource outside scope
```

## A note on typing

The SDK's `registerTool` is overloaded and generic, so an override that narrowed
it would not be assignable to the base class. The config object is typed by
`VouchToolConfig`, and tool callbacks take their argument type from an
annotation, as the example shows. Everything else passes through to the SDK
unchanged.

## Which workspace a call came from

If your agents run in workspaces with certificates of their own (SPIFFE), the server can check that each
call comes from the right one. Give it two files: which agent runs in which workspace, and the authority that
signs the certificates.

```ts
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
construct. It cannot add a `credential` parameter to a schema it does not own,
so the tool has to accept one already, or the client sends it in `_meta`. Say what its tools act
on with `guardServer(server, { guard, resource: { read_report: 'reports/{path}' } })`. Prefer `McpServer` where you can: a
wrapper someone has to remember to apply is a wrapper someone will forget.

## Related

- `examples/mcp_server_ts/` in the repository, a working filesystem server.
- The Python equivalent is `vouch.guard.mcp.FastMCP` in `vouch-protocol[mcp]`.
- `test-vectors/policy-rules/` is the cross-language contract the rules matcher meets in both implementations.

Apache-2.0.
