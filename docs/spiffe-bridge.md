# SPIFFE Bridge

**Applies to:** `vouch.identity.spiffe` (Python), `go-sidecar/spiffe` (Go), the guard in both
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

## TypeScript

The SPIFFE project does not maintain a library for Node.js, and the community packages are young. So the TypeScript SDK has no SPIFFE bridge yet.

A TypeScript server can still take part. A binding is an ordinary Data Integrity credential, so it can be checked with the agent's key. The peer's SPIFFE ID is in the URI SAN of the certificate Node.js returns from `tlsSocket.getPeerCertificate()`. I would rather add the guard option once there is a maintained library to read SVIDs with.

## Reason codes

Every refusal from the bridge is one of these fixed words, the same in Python and Go:

`spiffe_id_malformed`, `svid_malformed`, `svid_expired`, `svid_not_yet_valid`, `svid_untrusted`, `svid_unavailable`, `trust_domain_not_accepted`, `binding_malformed`, `binding_key_unresolved`, `binding_signature_invalid`, `binding_expired`, `binding_not_yet_valid`, `binding_lifetime_too_long`, `binding_names_another_agent`.

## What it protects against

- A Vouch Protocol credential stolen from an agent and sent from another workload.
- A workload that holds a valid SVID trying to use a credential of an agent it is not bound to.
- A binding forged with another key, or edited after signing.
- A binding for a trust domain the server does not accept.
- A binding made from an expired SVID.

The bridge depends on the SPIFFE side being sound. If an attacker can get a valid SVID for the agent's own workload, the bridge cannot tell them apart from the agent, which is the same limit mutual TLS already has.
