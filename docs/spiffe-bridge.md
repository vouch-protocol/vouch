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
  "proof": { "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "...": "..." }
}
```

Anyone with the agent's public key can verify it. It holds no secret and no SVID, so it is safe to publish.

The binding lasts one day by default and at most 30 days. That is on purpose. SVIDs rotate every hour or so, but the workload they name stays the same, so the binding names the workload and lives longer than any one SVID.

Before signing, the SDK checks the SVID. An expired SVID, one that is not valid yet, one the trust bundle did not sign, or one from the wrong trust domain is refused. So an agent cannot bind itself to an identity it does not currently hold.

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
| `the SPIFFE binding did not verify` | this agent's bindings have expired, or a presented one is forged |
| `the mTLS peer SPIFFE ID does not match the binding` | the agent is bound, but to another workload |

The option is off unless you turn it on. Without it, the guard behaves exactly as before, and the verification rules do not change. A refused call does not use the credential up.

The TLS layer still does its job. It verifies the peer's X.509-SVID against the SPIFFE trust bundle. The bridge reads the SPIFFE ID from that certificate and adds the agent check on top.

## Using it in Python

Fetch the SVID, sign the binding, and publish it:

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

`SpiffeBindings` verifies every binding when you load it, and refuses a forged one straight away. Each binding's window is checked again on every call.

By default the guard uses only the bindings you loaded. If you want callers to send their binding with the call, set `accept_presented=True` and pass `Call(spiffe_binding=...)`. Each presented binding is then fully verified on that call. A binding carries the Ed25519 proof alone, so for an issuer whose post-quantum key is pinned, or under `requirePostQuantum`, only a binding you loaded counts.

## Using it in Go

```go
facts, err := spiffe.FetchX509(ctx, "", time.Now())
binding, err := spiffe.IssueBinding(did, did+"#key-1", key, facts, spiffe.IssueOptions{})

check, err := spiffe.NewBindings(bindings, spiffe.BindingsOptions{TrustDomains: []string{"example.org"}})
guard, err := policy.Guard(signer.WithGuardPeerCheck(check))

peer, err := spiffe.PeerID(tlsConn.ConnectionState(), nil, time.Now())
decision := guard.Check(credential, signer.GuardCall{Action: "read", Resource: r, PeerSpiffeID: peer})
```

The Go package uses go-spiffe for SPIFFE IDs, SVID chains and the Workload API. A binding made in Python is byte for byte the binding Go makes from the same inputs. The shared vector is `test-vectors/spiffe/binding.json`. The SVID chain vector, `test-vectors/spiffe/svid-chains.json`, holds chains both must accept or refuse alike.

## Reading the peer from the connection

So far, the server passed the peer's SPIFFE ID to the guard by hand. The HTTP guard adapters can also read it themselves from the TLS connection. This is opt-in. Without it, nothing changes.

The rules are the same in every language, and every one of them is a refusal:

- The certificate has to come from the TLS layer. A header such as `X-Forwarded-Client-Cert` is never read, because anyone can send one.
- The TLS layer has to have verified it. A certificate the client only presented does not count, even when it names the right workload.
- The leaf certificate has exactly one URI SAN, a workload SPIFFE ID with a path, and it is not a CA.
- The trust domain is in the list you gave the adapter. The list is required, and an empty list accepts nobody.

When any rule fails, the call has no peer identity. A guard given the bridge then refuses it with `no SPIFFE ID from the mTLS peer`.

In Python, give the FastAPI or Starlette `RouteGuard` a `PeerCertificate`. It reads the ASGI `tls` extension, which your server fills in from the verified client certificate. An error in `client_cert_error` refuses it. If your server has no `tls` extension, it also reads a transport whose SSL context requires a client certificate and holds one it validated. Pass `bundle=` to check the chain against your trust bundle here as well.

```python
from vouch.guard.fastapi import RouteGuard
from vouch.identity import spiffe

route_guard = RouteGuard(
    Guard(policy, spiffe=spiffe.SpiffeBindings([binding], trust_domains=["example.org"])),
    peer_certificate=spiffe.PeerCertificate(["example.org"]),
)
```

In Go, `spiffe.PeerFromRequest` reads `r.TLS.VerifiedChains`. Your `tls.Config` must ask for client certificates and verify them (`tls.RequireAndVerifyClientCert`, or go-spiffe's `tlsconfig.MTLSServerConfig`). `spiffe.CallFromRequest` fills `PeerSpiffeID` on a `GuardCall` and replaces any value that was already there.

```go
opts := spiffe.PeerOptions{TrustDomains: []string{"example.org"}}
call := spiffe.CallFromRequest(r, signer.GuardCall{Action: "read", Resource: resource}, opts)
decision := guard.Check(credential, call)
```

In TypeScript, give `checkRequest` the Node.js socket of the request. It reads the certificate only when `socket.authorized` is `true`, which is Node's own verdict that the chain verified against the `ca` you gave `https.createServer`. Set `requestCert: true` there, and `rejectUnauthorized: false` if you want the guard to answer a caller with no certificate instead of the handshake failing.

```ts
const decision = await checkRequest(guard, request, {
  action: 'read',
  peerCertificate: { socket: req.socket, trustDomains: ['example.org'] },
});
```

## TypeScript

The TypeScript SDK has the bridge too, and it adds no dependency. It does not fetch an SVID from the Workload API, because the SPIFFE project does not maintain a Node.js library for that. Your mesh or SPIRE agent hands the workload its certificate, and Node.js checks it as part of TLS.

```ts
import { Agent, Guard, SpiffeBindings, issueBinding } from '@vouch-protocol-official/sdk';

const binding = issueBinding({ did, verificationMethod: `${did}#key-1`, privateKey }, 'spiffe://example.org/ns/prod/sa/agent');
const bindings = new SpiffeBindings([binding], { trustDomains: ['example.org'] });
const guard = new Guard(policy, { spiffe: bindings });
```

Pass the peer with each call as `peerSpiffeId`, or let `checkRequest` read it from the socket as above. `peerSpiffeIdFromSocket(socket, { trustDomains })` and `peerSpiffeIdFromCertificate(der, { trustDomains })` give you the ID directly. Node.js reports the certificate as DER bytes, and the SDK reads the URI SAN from those bytes itself, so a SAN written to look like two entries cannot fool it.

A binding made in TypeScript is byte for byte the binding Python and Go make from the same inputs. `test-vectors/spiffe/binding.json` checks all three. A runnable example is `packages/sdk-ts/examples/spiffe-peer-guard.ts`. It makes a small trust domain with `openssl`, starts an https server, and shows the bound workload allowed, another workload refused, and a spoofed header ignored.

## Reason codes

Every refusal from the bridge is one of these fixed words, the same in Python, TypeScript and Go:

`spiffe_id_malformed`, `svid_malformed`, `svid_expired`, `svid_not_yet_valid`, `svid_untrusted`, `svid_unavailable`, `trust_domain_not_accepted`, `binding_malformed`, `binding_key_unresolved`, `binding_signature_invalid`, `binding_expired`, `binding_not_yet_valid`, `binding_lifetime_too_long`, `binding_names_another_agent`.

## What it protects against

- A Vouch Protocol credential stolen from an agent and sent from another workload.
- A workload that holds a valid SVID trying to use a credential of an agent it is not bound to.
- A binding forged with another key, or edited after signing.
- A binding for a trust domain the server does not accept.
- A binding made from an expired SVID.
- A client identity taken from a forwarded header, or from a certificate the TLS layer did not verify.

The bridge depends on the SPIFFE side being sound. If an attacker can get a valid SVID for the agent's own workload, the bridge cannot tell them apart from the agent, which is the same limit mutual TLS already has.
