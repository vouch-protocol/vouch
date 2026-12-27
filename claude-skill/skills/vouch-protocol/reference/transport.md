# Identity-Native Transport Reference

The transport layer lets you send a message to an agent using only its DID
(its public identity), instead of its IP address or domain.

You'd use it when the agent you want to reach has no fixed address. Think of
calling a person's phone number instead of their desk phone: wherever they
are, the call finds them.

The transport layer is `vouch.profiles.transport`. It routes a message to an
identity and doesn't care how the bytes get there. It works in this order:

- It ships its own identity-first resolver, which works today over ordinary
  HTTPS.
- When UDNA (Universal DID-Native Addressing, a general identity-native
  network layer) is present, it builds on that.
- For any `did:web` peer, it falls back to standard DNS and HTTPS.

This is optional. The identity-first path is opt-in, and the HTTP fallback
means an agent is always reachable. Vouch Protocol develops the resolver in
the open and tracks the W3C UDNA Community Group, so the two interoperate as
UDNA's baseline lands.

## In every language

Sealed envelopes, signed routes and the transport manager are in Python, TypeScript, Go, Rust, C++, .NET, Java and Swift (new in the next release outside Python). The names are `buildEnvelope`, `openEnvelope`, `buildRouteRecord`, `verifyRouteRecord` and `TransportManager`, spelled each language's way.

```typescript
const { wire } = buildEnvelope({ from: did, to: peerDid, payload: JSON.stringify(credential) });
const opened = openEnvelope(wire);
```

You give the transport manager the transports that connect. The rest of this page shows the Python resolver and rendezvous. See `media.md` for an example in each language.

## Why it exists

Agents come and go, start sub-agents, and move across hosts and clouds. They
rarely hold a stable domain or IP. But they always hold a key, so a DID is the
only handle that stays the same.

Routing by identity matches how agents actually run. Vouch Protocol already
makes a DID accountable (identity, reputation, liability). The transport layer
answers how to reach it.

## How it routes

`TransportManager` holds an ordered list of transports and tries them in order
of preference:

1. Identity-first routing, when the peer has published a route. This resolves
   the DID to the agent's current endpoint.
2. `HttpTransport` (did:web, DNS, HTTPS), the fallback that works for everyone.

If a transport can't reach a peer, it raises `TransportUnavailable`, and the
manager moves to the next one. It does the same after any other error in a
transport, such as an unsafe address or a connection that breaks.
`DeliveryResult.attempts` records the path taken, for example
`["udna", "http"]`.

The same message can arrive twice. A timeout can come after the peer already
took it, and then the manager sends it again through the next transport. So
check every message you receive with one `vouch.Verifier` that has a replay
store, and share it between all your inboxes. The first copy passes, and the
second is refused as a replay.

## Reaching an agent by DID, today

`did:web` answers "where is this domain?". An agent's real question is "where
is this identity right now?", and `did:web` can't answer that without a domain
and DNS. The rendezvous resolver answers it directly, and it ships now.

A rendezvous is a meeting point: a server where agents post where they can be
found. It works like this:

1. An agent binds its DID to its current endpoint. It signs that binding with
   the DID's own key (a `RouteRecord`) and publishes it.
2. A sender that knows only the DID resolves it to the live endpoint. The
   sender checks that the agent itself signed the route.
3. The lookup key on the wire is `sha256(did)`, so a lookup never reveals the
   DID itself.

Two backends ship. Both use the same record format and the same checks:

- **In-memory resolver:** for tests and single-process use.
- **HTTPS rendezvous you can deploy:** `RendezvousService` /
  `build_rendezvous_app` on the server, and `HttpRendezvousResolver` /
  `HttpRendezvousChannel` on the client. It runs the whole path over plain
  HTTPS, with no DNS tying the agent to a location.

### Why the rendezvous doesn't need to be trusted

The rendezvous stores and serves signed records, but you never have to believe
it. The client re-checks every record's signature locally, and checks that the
record's DID is the one it asked for.

A malicious or hacked rendezvous can hide a record. It can't forge a route or
swap in another identity's route, because it doesn't hold the agent's key.

### Limits the rendezvous and client enforce

On the server:

- It keeps a record only when its signed sequence number (`seq`) is newer than
  the one it already holds for that DID and facet. It caps a record's lifetime
  at 24 hours. So re-posting an old record changes nothing.
- It reads at most 16 KiB per record and answers 413 beyond that.
- It holds at most 100,000 records and answers 503 for a new one when full.
- Each source address may add at most 30 new records a minute and gets 429
  beyond that. An IPv6 client counts by its /64. Updates to a record the
  rendezvous already holds don't count.
- When a record is dropped, its sequence number is kept as a floor until no
  older record can still be live. So an old record can't be posted again.
- Expired records are dropped, and `purge_expired()` drops them on demand.

On the client:

- It refuses a record for another facet, a record with no sequence number, and
  a record older than the newest it has accepted for that DID and facet. It
  remembers up to 10,000 such pairs, set with `max_remembered`.
- It reads at most 16 KiB of a reply.
- Outbound requests go to the address that was checked. So a name that
  resolves differently a second time can't redirect them.

Swapping the single rendezvous for a real overlay network (libp2p, or UDNA's
DHT when its baseline lands) reuses this record format and these checks
unchanged. It plugs in behind the same channel interface.

## What "route by DID" means

The DID Document (the JSON with the DID and public key) is a key store, not a
routing target. Its job is to give you the public key so you can check
signatures. The location comes from somewhere else:

- In `did:web`, the location is a `serviceEndpoint` you fetch over DNS and
  HTTPS.
- In identity-first routing, the agent publishes a signed route record under
  its DID, and a resolver maps the DID to the agent's current endpoint. So
  there's no domain to seize and no DNS to poison.

The key stays constant. The location changes, and the agent publishes it
itself.

## Payload preservation

The message travels as a `VouchEnvelope`. It carries three things unchanged:

- the signed Vouch Protocol credential, with its Data Integrity proof,
- liability attestations, and
- provenance metadata.

On receipt, a JCS-canonical SHA-256 content digest is checked. This is an
unkeyed hash, so it only catches accidental damage, like a flipped bit or a
cut-off copy.

What actually proves the payload is genuine is the Data Integrity proof inside
it. The receiver checks that with `vouch.Verifier`. The `from` field is only a
label until that check ties it to the credential's issuer.

Switching transports never re-signs or strips the payload.

## Quick start

```python
from vouch import Signer, generate_identity
from vouch.profiles.transport import TransportManager, build_envelope

kp = generate_identity(domain="agent.example.com")
signer = Signer(private_key=kp.private_key_jwk, did=kp.did)
credential = signer.sign(intent={
    "action": "settle_invoice",
    "target": "invoice-42",
    "resource": "https://api.example.com/invoices/42",
})

envelope = build_envelope(
    from_did=kp.did,
    to_did="did:web:peer.example.com",
    payload=credential,
)

manager = TransportManager.default(private_key_jwk=kp.private_key_jwk)
result = await manager.dispatch(envelope)
print(result.transport)   # "udna" or "http"
```

To reach an agent by DID over a rendezvous instead of did:web:

```python
from vouch.profiles.transport import (
    HttpRendezvousResolver, HttpRendezvousChannel, build_route_record,
)

# The agent announces its current inbox, signed under its DID.
resolver = HttpRendezvousResolver("https://rendezvous.example.com")
await resolver.announce(build_route_record(
    did=agent_did, endpoint="https://agent.example/inbox", private_key=agent_ed25519,
))

# A sender that knows only the DID resolves it and delivers, verifying locally.
channel = HttpRendezvousChannel(resolver)
reply = await channel.exchange(f"udna://{agent_did}/vouch.message", frame)
```

The UDNA SDK is an optional extra (`pip install "vouch-protocol[transport]"`).
Without it, the SDK-backed path stays off, and dispatch falls through to HTTP
or the rendezvous. So the code above runs unchanged.

## Security note

The reference UDNA SDK (`udna_sdk` v1.0.x) checks the peer's identity during
its handshake. It doesn't keep the channel confidential: its session key is
derived from public values. So don't treat that channel as private yet.

Vouch Protocol doesn't rely on it. Envelope payloads are signed credentials, so
they stay intact and provably genuine end to end, whichever transport carries
them. For confidential payloads, encrypt at the application layer before
sealing, or use a transport with real channel encryption.

## See also

- `docs/HYBRID_TRANSPORT.md` for the architecture and the rendezvous resolver.
- `docs/udna-upstream-proposal.md` for interoperability notes, including the
  handshake confidentiality finding and an ephemeral-X25519-with-HKDF approach.
