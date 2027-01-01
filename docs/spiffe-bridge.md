# SPIFFE Bridge

**Applies to:** `vouch.identity.spiffe` (Python), `go-sidecar/spiffe` (Go), `@vouch-protocol-official/sdk` (TypeScript), the guard in all three
**Install:** `pip install "vouch-protocol[spiffe]"` (Python 3.10 or later) to read SVIDs from the Workload API

## The problem

Many teams already give every workload an identity with SPIFFE. SPIRE, or a service mesh, hands each running service a short-lived certificate (an X.509-SVID) or token (a JWT-SVID). Services then check each other with mutual TLS.

That answers one question: which workload is calling me.

A Vouch Protocol credential answers another: which agent signed this request, and what did it ask to do.

On its own, each answer leaves a gap. A credential copied off an agent's machine still verifies when someone else sends it. A workload with a valid SVID can still send a credential that belongs to some other agent.

The SPIFFE bridge closes that gap by tying the two together. A server can then ask: did this agent sign this request, and is it coming from the workload this agent said it runs as?

## How it works

There are two parts.

### 1. The binding credential

The agent signs a small credential with its own key. I call it a binding. It says: "I am this agent DID, and I run as this SPIFFE ID."

```json
{
  "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
  "type": ["VerifiableCredential", "VouchSpiffeBinding"],
  "id": "urn:uuid:...",
  "issuer": "did:key:z6Mk...",
  "validFrom": "2026-12-01T12:00:00Z",
  "validUntil": "2026-12-02T12:00:00Z",
  "credentialSubject": {
    "id": "did:key:z6Mk...",
    "spiffeId": "spiffe://example.org/ns/prod/sa/agent",
    "trustDomain": "example.org"
  },
  "proof": [
    {
      "type": "DataIntegrityProof",
      "cryptosuite": "eddsa-jcs-2022",
      "verificationMethod": "did:key:z6Mk...#z6Mk...",
      "...": "..."
    },
    {
      "type": "DataIntegrityProof",
      "cryptosuite": "mldsa44-jcs-2024",
      "verificationMethod": "did:key:z6Mk...#key-2",
      "...": "..."
    }
  ]
}
```

It carries two signatures, Ed25519 and ML-DSA, as tool calls and grants do. Sign it with `post_quantum=False` (`vouch bind --no-post-quantum`) for the Ed25519 signature alone. Anyone with the agent's public keys can verify it. It holds no secret and no SVID, so it is safe to publish.

The binding lasts one day by default and at most 30 days. That is on purpose. SVIDs rotate every hour or so, but the workload they name stays the same, so the binding names the workload and lives longer than any one SVID.

When your code signs a binding from an SVID, the SDK checks that SVID first. An expired one, or one that is not valid yet, is refused. An SVID that comes from the Workload API (`fetch_svid`), or one you give together with its trust bundle (`bundle=`), must also be signed by that bundle and belong to its trust domain. `vouch bind` checks the dates and the name in the certificate you give it, and it also takes the name alone (`vouch bind spiffe://example.org/alice`), for when the certificate is not at hand. A binding made with a wrong name opens nothing: the call still has to come from that workspace, and the server checks the caller's certificate against its own trust bundle.

A binding says where an agent runs. It opens nothing by itself. A call still has to be signed by that agent, and it still has to come from that workspace over mutual TLS. So no binding lets one agent in as another.

Only a CA may sign on the way from the bundle to the SVID. Every certificate that signs, the bundle's own included, must say it is a CA, may sign certificates when it lists its key usages, must stay within its path length, and must allow the SVID's trust domain when it carries name constraints. An SVID leaf may not be a CA or sign certificates, and its key must be allowed to sign (`digitalSignature`). A chain that marks any other extension critical than the ones checked here (basic constraints, key usages, names, name constraints, key identifiers), such as a certificate policy, is refused rather than half checked.

A bundle belongs to one trust domain. A py-spiffe bundle says which; a bundle given as bare certificates does not, so pass `trust_domain=`, or the CA must name its trust domain in a SPIFFE URI SAN (`spiffe://example.org`). Otherwise the SVID is refused with `trust_domain_not_accepted`, because one domain's CA could otherwise vouch for another domain's SPIFFE IDs. Without these rules, a workload could use its own SVID key to sign a certificate for another workload's SPIFFE ID. The Python SDK and the Go sidecar reach the same verdict on the chains in `test-vectors/spiffe/svid-chains.json`.

### 2. The guard option

A server hands its guard a list of bindings it accepts. For each call, it also passes the SPIFFE ID of the mTLS peer, which it reads from the peer's verified certificate.

After the credential verifies, the guard does one more check. It looks for a valid binding, signed by the credential's verified issuer, that names exactly that peer SPIFFE ID. If there is none, the call is refused with `untrusted issuer` and one fixed detail:

| Detail | Meaning |
|---|---|
| `no SPIFFE ID from the mTLS peer` | the call came without a peer identity |
| `the mTLS peer SPIFFE ID is malformed` | the peer's ID is not a valid workload SPIFFE ID |
| `the mTLS peer trust domain is not accepted` | the peer is outside the trust domains you listed |
| `no SPIFFE binding for this issuer` | no binding names this agent |
| `the SPIFFE binding did not verify` | this agent's bindings have expired or are not signed with its key, or a presented one is forged |
| `the mTLS peer SPIFFE ID does not match the binding` | the agent is bound, but to another workload |

The option is off unless you turn it on, and the verification rules do not change. A server that reads the workspace and has a guard without this option would check nothing, so an adapter given a certificate reader refuses to build with such a guard, and the guard refuses a call that names a workspace with `this server does not check which workspace a call comes from`. A refused call does not use the credential up.

The TLS layer still does its job. It verifies the peer's X.509-SVID against the SPIFFE trust bundle. The bridge reads the SPIFFE ID from that certificate and adds the agent check on top.

## Using it in Python

On the command line, `vouch bind alice.pem` does it all: it checks the workspace's certificate, signs the binding with the agent's saved identity, and adds it to `bindings.json`.

In code, fetch the SVID, sign the binding, and publish it:

```python
from vouch.identity import spiffe

svid = spiffe.fetch_svid()          # X.509-SVID from SPIFFE_ENDPOINT_SOCKET, checked
binding = spiffe.issue_binding(signer, svid)
```

For a JWT-SVID, pass `kind="jwt", audience="..."`.

On the server:

```python
from vouch.guard import Guard, Call
from vouch.identity import spiffe

bindings = spiffe.SpiffeBindings([binding], trust_domains=["example.org"])
guard = Guard(policy, spiffe=bindings)

peer = spiffe.peer_spiffe_id(ssl_socket.getpeercert(binary_form=True))
decision = guard.check(credential, Call("read", resource, peer_spiffe_id=peer))
```

`SpiffeBindings` takes the bindings, or the file they are in: `SpiffeBindings("bindings.json")`, which is read again at every call. It checks every binding when it loads it, and refuses to start with a forged one. When a forged one is added while the server runs, only that one is left out, and the log names it. Each binding's window is checked again on every call.

An agent at a domain (a did:web) keeps its key at that domain, so the signature on its binding is checked when the agent calls, with the key its call was checked with. A forged one is refused then, and the log names it once. The rest (how long it lasts, and its trust domain) is checked at the start. When the agent gets a new key, run `vouch bind` again.

By default the guard uses only the bindings you loaded. If you want callers to send their binding with the call, set `accept_presented=True` and pass `Call(spiffe_binding=...)`. Each presented binding is then fully verified on that call. A binding follows the rule of the call it comes with. When post-quantum is asked of an agent (its call's ML-DSA proof was checked, you pinned its ML-DSA key, or the policy sets `requirePostQuantum`, the default), its binding counts only with both signatures, and the ML-DSA one is checked with the key the call was checked with. That holds for a binding you loaded and for one that came with the call. Under a job card whose owner you pinned with both keys, an agent whose ML-DSA key the guard does not know is checked on its Ed25519 signature, on its call and on its binding. A did:key does not carry its ML-DSA key, so pin it in the policy (`trust.keys`). `verify_binding` takes the key as `mldsa_public_key=`.

You can give the guard an object of your own instead of `SpiffeBindings`: it needs `refusal(did, peer_spiffe_id, **more)`, which returns None when the caller is fine, or the words of a refusal. Give it `spiffe_ids(did)` too, which returns the SPIFFE IDs you keep for that agent, or an empty list. For an agent with an ID there, the guard takes the ML-DSA key you pinned, or the one that the root's own grant names, and none that a grant further down the chain names. Without `spiffe_ids` the guard cannot tell whom your object knows, so it holds every agent to that, and its log says to add `spiffe_ids`. The same holds under a job card.

## Using it in Go

```go
facts, err := spiffe.FetchX509(ctx, "", time.Now())
binding, err := spiffe.IssueBinding(did, signer.SignerVerificationMethod(did), key, facts,
	spiffe.IssueOptions{MLDSAPrivateKey: mldsaKey})

check, err := spiffe.NewBindings(bindings, spiffe.BindingsOptions{TrustDomains: []string{"example.org"}})
guard, err := policy.Guard(signer.WithGuardPeerCheck(check))

peer, err := spiffe.PeerID(tlsConn.ConnectionState(), nil, time.Now())
decision := guard.Check(credential, signer.GuardCall{Action: "read", Resource: r, PeerSpiffeID: peer})
```

`spiffe.LoadBindings("bindings.json", options)` does the same with the file that `vouch bind` writes, and reads it again at every call.

The Go package uses go-spiffe for SPIFFE IDs, SVID chains and the Workload API. A binding made in Python is byte for byte the binding Go makes from the same inputs. The shared vector is `test-vectors/spiffe/binding.json`. The SVID chain vector, `test-vectors/spiffe/svid-chains.json`, holds chains both must accept or refuse alike.

## Reading the peer from the connection

So far, the server passed the peer's SPIFFE ID to the guard by hand. The MCP guard and the HTTP guard adapters can also read it themselves from the TLS connection. This is opt-in. Without it, nothing changes.

The rules are the same in every language, and every one of them is a refusal:

- The certificate has to come from the TLS connection. A header such as `X-Forwarded-Client-Cert` is never read, because anyone can send one.
- The leaf certificate has exactly one URI SAN, a workload SPIFFE ID with a path, and it is not a CA. Its key usage allows `digitalSignature` and not `keyCertSign` or `cRLSign`.
- The leaf has to chain to an authority of the trust domain its own SPIFFE ID names. You give the adapter the trust bundle of each trust domain you accept. A certificate authority that belongs to another domain, a federated partner for example, cannot mint IDs for yours, even when your server trusts that authority for TLS.
- The path to the authority runs through the intermediates the peer sent, in any order. Every certificate on the path has to be inside its validity window. A certificate the peer sent that is not on the path is ignored, whatever its dates.
- A name constraint on a kind of name the check does not read (a directory name, an otherName, a registeredID) refuses the chain when its extension is marked critical, and is ignored when it is not, as RFC 5280 says.
- The leaf and every authority above it may use ECDSA P-256 or P-384 with SHA-256 or SHA-384, RSA (PKCS #1 v1.5 or PSS) of 2048 to 16384 bits with SHA-256, SHA-384 or SHA-512, and ML-DSA-44, ML-DSA-65 and ML-DSA-87 (RFC 9881). An ML-DSA certificate marked for encryption is refused too. Anything else, such as Ed25519, P-521, SHA-1 or a smaller RSA key, is refused, and the refusal names it. This holds in all eight SDKs.
- No bundle, no reader. An adapter given no bundle, or a trust domain with no authority, refuses to build.

When any rule fails, the call has no peer identity. A guard given the bridge then refuses it with `no SPIFFE ID from the mTLS peer`.

In Python, give the FastAPI or Starlette `RouteGuard` a `PeerCertificate` made from your bundles. It reads the ASGI `tls` extension: the connection must say `tls_used`, carry a `client_cert_chain`, and have no `client_cert_error`.

```python
from vouch.guard.fastapi import RouteGuard
from vouch.identity import spiffe

route_guard = RouteGuard(
    Guard(policy, spiffe=spiffe.SpiffeBindings([binding], trust_domains=["example.org"])),
    peer_certificate=spiffe.PeerCertificate({"example.org": "workspaces-ca.pem"}),
)
```

### An MCP server, from start to end

**1. Say where each agent runs.** Run this where the agent's identity is, with the certificate of its workspace:

```bash
vouch bind alice.pem --valid-for 30d
```

It signs the binding and writes it to `bindings.json`. Then put the file next to the server.

One file holds all your agents. For the next agent, or to renew this one before the 30 days are over, copy the server's `bindings.json` to the folder where that agent's identity is, run `vouch bind` there, and put the file back. The command adds to the file and keeps the others.

**2. Say whose agents may call.** The server needs a policy file, like every guarded server. `yourcompany.com` is who gives your agents their grants:

```bash
vouch policy init --root yourcompany.com
```

**3. Write the server.** This is a whole `server.py`:

```python
from vouch.guard import Guard
from vouch.guard.mcp import FastMCP
from vouch.identity import spiffe

mcp = FastMCP(
    "files",
    guard=Guard(spiffe=spiffe.SpiffeBindings("bindings.json")),
    peer_certificate=spiffe.PeerCertificate({"example.org": "workspaces-ca.pem"}),
    hostname="tools.example.org",
)

@mcp.tool(resource="reports/{path}")
def read(path: str) -> str:
    return open(f"reports/{path}").read()

app = mcp.streamable_http_app()
```

- `bindings.json` is read again at every call. A new binding counts at once, and one you take out stops at once.
- `workspaces-ca.pem` holds the authority that signs your workspaces' certificates. It is read when the server starts.
- `hostname` is the name your callers use, on any port. The MCP library answers only to `localhost` until it is told a name, and says 421 to the rest. `localhost` goes on working, for a health check on the same machine.

`guard_server(server, guard=..., peer_certificate=..., hostname=...)` does the same for a server you already have. The policy file can list names too, in `network.allowedHosts`.

**4. Start it.** Uvicorn checks the client's certificate, but it does not pass it on to your app. One class does that:

```bash
uvicorn server:app --http vouch.integrations.uvicorn_tls:HTTPProtocol --ssl-keyfile server.key --ssl-certfile server.pem --ssl-ca-certs workspaces-ca.pem --ssl-cert-reqs 2
```

- `--http` names the class. It is the one uvicorn uses anyway, and it also tells your app which certificate the client used. Uvicorn takes a class here from release 0.36. In code, any release takes `uvicorn.run("server:app", http=HTTPProtocol, ...)`.
- `--ssl-keyfile` and `--ssl-certfile` are your server's own key and certificate.
- `--ssl-ca-certs` is the authority that signs your workspaces' certificates.
- `--ssl-cert-reqs 2` means every client must show a certificate. Without it the guard sees no peer, and refuses the call.

The same command serves a FastAPI app.

**5. Call it.** The agent shows its workspace's certificate when it connects, and signs the call as always. This is a whole `alice.py`, where `server-ca.pem` is the authority that signed the server's certificate:

```python
import asyncio
import ssl

import httpx2
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from vouch import sign_intent

tls = ssl.create_default_context(cafile="server-ca.pem")
tls.load_cert_chain("alice.pem", "alice.key")


async def main():
    signed = sign_intent("read", target="files", resource="reports/q3.md")
    url = "https://tools.example.org:8000/mcp"
    async with httpx2.AsyncClient(verify=tls) as over_tls:
        async with streamable_http_client(url, http_client=over_tls) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                meta = {"com.vouch-protocol/credential": signed}
                print(await session.call_tool("read", {"path": "q3.md"}, meta=meta))


asyncio.run(main())
```

This is for mcp 2.x. With mcp 1.x, write `httpx` where it says `httpx2`, and `as (read, write, _)` where it says `as (read, write)`.

Start it with the grant the agent was given:

```bash
VOUCH_GRANT=grant.json python alice.py
```

The same call sent from another workspace is refused.

To run several workers, add `--workers 2` to the command and give `FastMCP` `stateless_http=True`. Each worker is a program of its own. A session would live in one of them, and the next call may reach another. Each one also remembers by itself which signed calls it has seen. Give them one memory in the policy, so that a signed call runs once in all of them together: `"network": {"replayStore": "redis://localhost:6379"}`. For that, install `vouch-protocol[redis]`.

A few things to know:

- Every call is read from its own connection. So two workspaces can use one server, and one of them cannot use a call that the other one signed.
- A call over stdio has no certificate, and a guard that checks workspaces refuses it. A WebSocket connection has none either.
- When the setup leaves something out, every call is refused, and the log says once what to add.
- If a proxy in front of your server ends the TLS connection, the server never sees the workspace's certificate. End it at uvicorn.
- If your workspaces' certificates are signed through another certificate (an intermediate), it works on Python 3.13 and later. On an earlier Python, add that certificate to `workspaces-ca.pem`.

Hypercorn, Daphne and Granian do not pass the client's certificate on either. There, end TLS in a layer you control that sets `scope["extensions"]["tls"]`, or subclass the server's protocol and set it with `spiffe.tls_extension_from_ssl_object(transport.get_extra_info("ssl_object"))`. That helper reports a client certificate only when the connection's SSL context requires one and the handshake validated it. On Python 3.13 and later it also passes the verified chain, so a workload certificate issued through an intermediate works. On earlier versions it passes the leaf alone, so only a leaf signed directly by a certificate in your bundle is accepted. The uvicorn class uses the same helper.

In Go, build a `spiffe.PeerReader` with `NewPeerReader`, giving it the trust domains and a bundle source such as a go-spiffe `x509bundle.Set`. `PeerFromRequest` takes the certificates the client presented (`r.TLS.PeerCertificates`) and has the Vouch Protocol core check them against the bundle of the leaf's own trust domain, with the same rules as every other SDK. It therefore works with `tls.RequireAndVerifyClientCert`, with `tls.RequestClientCert`, and with go-spiffe's `tlsconfig.MTLSServerConfig`, which verifies in its own callback and leaves `r.TLS.VerifiedChains` empty. `CallFromRequest` fills `PeerSpiffeID` on a `GuardCall` and replaces any value that was already there.

```go
reader, err := spiffe.NewPeerReader(spiffe.PeerOptions{TrustDomains: []string{"example.org"}, Bundles: bundles})
call := reader.CallFromRequest(r, signer.GuardCall{Action: "read", Resource: resource})
decision := guard.Check(credential, call)
```

In TypeScript, build a `PeerSpiffe` from your bundles and give `checkRequest` the Node.js socket of the request. It reads the certificate only when `socket.authorized` is `true`, which is Node's own verdict that the chain verified against the `ca` you gave `https.createServer`. The Vouch Protocol core then walks the chain the peer sent, trying every certificate that could have issued the one below it, up to an authority of the leaf's trust domain. Every signer on the way has to be a CA that may sign certificates, inside its validity window, within its path length and its name constraints (matched against the SPIFFE ID's trust domain), and with no critical extension the check does not read. These are the same rules Python and Go apply, and `test-vectors/spiffe/svid-chains.json` holds the chains all three must judge alike. Two details are worth knowing. A signer that constrains IP or email names refuses a leaf that carries one, and so does a DNS constraint with a leaf name written with a trailing dot: all three refuse, rather than each placing the name its own way. And Go's certificate parser cannot load a URI name constraint written with a trailing dot at all, so Go refuses such a chain before the SPIFFE check runs. The search is bounded the same way in every SDK: a chain of at most 64 certificates, at most eight intermediates on the path, a certificate sent twice counted once, and at most 64 signature checks. Set `requestCert: true` on the server, and `rejectUnauthorized: false` if you want the guard to answer a caller with no certificate instead of the handshake failing.

```ts
const peer = new PeerSpiffe({ bundles: { 'example.org': 'workspaces-ca.pem' } });
const decision = await checkRequest(guard, request, {
  action: 'read',
  peerCertificate: { socket: req.socket, peer },
});
```

An MCP server built with `@vouch-protocol-official/mcp-guard` takes the same reader. This is a whole server. It makes a server and a transport for each request, with one guard for them all, so any number of agents can call it:

```ts
import * as fs from 'node:fs';
import * as https from 'node:https';

import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { Guard, PeerSpiffe, SpiffeBindings } from '@vouch-protocol-official/sdk';
import { McpServer } from '@vouch-protocol-official/mcp-guard';
import { z } from 'zod';

const guard = new Guard(undefined, { spiffe: new SpiffeBindings('bindings.json') });
const peerCertificate = new PeerSpiffe({ bundles: { 'example.org': 'workspaces-ca.pem' } });

function files() {
  const server = new McpServer({ name: 'files', version: '1.0.0' }, { guard, peerCertificate });
  server.registerTool(
    'read',
    { inputSchema: { path: z.string() }, resource: 'reports/{path}' },
    async ({ path }: { path: string }) => ({
      content: [{ type: 'text', text: fs.readFileSync(`reports/${path}`, 'utf8') }],
    }),
  );
  return server;
}

const tls = {
  key: fs.readFileSync('server.key'),
  cert: fs.readFileSync('server.pem'),
  ca: fs.readFileSync('workspaces-ca.pem'),
  requestCert: true,
};
https
  .createServer(tls, async (req, res) => {
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    await files().connect(transport);
    await transport.handleRequest(req, res);
  })
  .listen(8000);
```

`bindings.json` is what `vouch bind` writes (step 1 above). `new Guard(undefined, ...)` reads the policy file, `./vouch-policy.json`.

If your workspaces' certificates are signed through another certificate (an intermediate) and you run more than one Node.js process, put that certificate in `workspaces-ca.pem` too. A client that comes back does not send it again, and may reach a process that never saw it.

## TypeScript

The TypeScript SDK has the bridge too, and it adds no dependency. It does not fetch an SVID from the Workload API, because the SPIFFE project does not maintain a Node.js library for that. Your mesh or SPIRE agent hands the workload its certificate, and Node.js checks it as part of TLS.

```ts
import { Guard, SpiffeBindings, issueBinding, signerVerificationMethod } from '@vouch-protocol-official/sdk';

const binding = issueBinding(
  { did, verificationMethod: signerVerificationMethod(did), privateKey, mldsaSecretKey },
  'spiffe://example.org/ns/prod/sa/agent',
);
const bindings = new SpiffeBindings([binding], { trustDomains: ['example.org'] });
const guard = new Guard(policy, { spiffe: bindings });
```

Pass the peer with each call as `peerSpiffeId`, or let `checkRequest` read it from the socket as above. `peerSpiffeIdFromSocket(socket, { bundles })` and `peerSpiffeIdFromCertificate(chain, { bundles })` give you the ID directly. Node.js reports the certificate as DER bytes, and the SDK reads the URI SAN from those bytes itself, so a SAN written to look like two entries cannot fool it.

A binding with the Ed25519 signature alone made in TypeScript is byte for byte the binding Python and Go make from the same inputs. `test-vectors/spiffe/binding.json` checks all three. An ML-DSA signature is new each time, so `test-vectors/spiffe/bindings.json` checks that all three take and refuse the same bindings with both signatures. A runnable example is `packages/sdk-ts/examples/spiffe-peer-guard.ts`. It makes a small trust domain with `openssl`, starts an https server, and shows the bound workload allowed, another workload refused, and a spoofed header ignored.

## Rust, C++, .NET, Java and Swift

These five guards read the caller's certificate too. Make a `PeerCertificate` from the trust bundle of each trust domain you accept, and give it to the guard. Then give each call the chain your TLS layer reports, in DER and leaf first. Once the guard has a `PeerCertificate`, a SPIFFE ID your code passes in by hand no longer counts.

```rust
let options = GuardOptions::new()
    .spiffe(bindings)
    .peer_certificate(PeerCertificate::new(&[("example.org", ca_pem)])?);
let call = Call { peer_certificate: Some(chain), ..Call::new("read", resource) };
```

```csharp
var gate = new Guard(policy, new GuardOptions {
    Spiffe = bindings,
    PeerCertificate = new PeerCertificate(new Dictionary<string, string> { ["example.org"] = caPem }),
});
gate.Check(credential, new Call("read", resource) { PeerCertificate = chain });
```

The C++, Java and Swift guards take the same two things, a `PeerCertificate` in the guard options and the chain on each call. Each SDK's README shows its own lines. The Vouch Protocol core checks the chain, so the rules above and the accepted keys and signatures are the same as in Python, TypeScript and Go. The shared cases are in `test-vectors/spiffe/peer-certificates.json` and `test-vectors/spiffe/svid-certificates.json`.

A server that resumes an earlier TLS session sees only the leaf. Each `PeerCertificate` remembers, for each trust domain, the intermediates that were on a path it accepted before, and tries them for such a leaf. Each one is checked again every time.

## Reason codes

Every refusal from the bridge is one of these fixed words, the same in every SDK:

`spiffe_id_malformed`, `svid_malformed`, `svid_expired`, `svid_not_yet_valid`, `svid_untrusted`, `svid_unavailable`, `trust_domain_not_accepted`, `binding_malformed`, `binding_key_unresolved`, `binding_signature_invalid`, `binding_expired`, `binding_not_yet_valid`, `binding_lifetime_too_long`, `binding_names_another_agent`.

A few that are easy to mix up, when the adapter reads the peer:

- No TLS, or TLS with no client certificate: `svid_unavailable`.
- A client certificate the TLS layer did not verify (a `client_cert_error` in the ASGI extension, a Node.js socket whose `authorized` is not `true`): `svid_untrusted`.
- A leaf outside its own validity window: `svid_expired` or `svid_not_yet_valid`. An intermediate outside its window cannot be on the path, so a chain that has no other path is `svid_untrusted`.
- A binding whose agent key cannot be found, including a key resolver that fails: `binding_key_unresolved`.

## What it protects against

- A Vouch Protocol credential stolen from an agent and sent from another workload.
- A workload that holds a valid SVID trying to use a credential of an agent it is not bound to.
- A binding forged with another key, or edited after signing.
- A binding for a trust domain the server does not accept.
- A binding made from an expired SVID.
- A client identity taken from a forwarded header, or from a certificate that does not chain to the trust bundle of the domain it names.

The bridge depends on the SPIFFE side being sound. If an attacker can get a valid SVID for the agent's own workload, the bridge cannot tell them apart from the agent, which is the same limit mutual TLS already has.
