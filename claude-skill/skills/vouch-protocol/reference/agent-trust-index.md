# The Agent Trust Index

The Agent Trust Index checks public AI agents and asks one question about each:
can this agent prove who it is?

It's an open benchmark published with Vouch Protocol. It measures how many agents
out there have a provable identity. It doesn't judge whether an agent is good,
safe or useful.

## What it measures

Each agent gets a score out of 100:

- **60 points** for a cryptographic identity that resolves. That means a
  `did:web` that leads to a real DID document (the small public file that holds
  the agent's keys).
- **40 points** if that identity carries a public key you can actually use.

Grades: A is 90 or above, then B, C and D, and F is below 40. An agent with no
identity that resolves scores zero.

A `did:web` resolves when the document its domain serves at
`/.well-known/did.json` names that same DID as its `id`. For `example.com` the
`id` has to be exactly `did:web:example.com`. A document with another `id`, or
with no `id`, is some other identifier's document, so it earns no points and
nothing in it is counted. Neither does a document that is not valid JSON, such
as one that holds `NaN` or `Infinity`.

The key earns its 40 points only when the grader can read it. It reads a JWK or
a Multikey of these types: Ed25519, ML-DSA-44, SLH-DSA-SHA2-128s, P-256, P-384,
secp256k1 and RSA (2048, 3072 or 4096 bits). Each must have its exact codec and
length (for a JWK, its `kty`, `crv` or `alg`, and the length of each part), and
Ed25519, P-256, P-384 and secp256k1 keys must be real points on their curve (a
Multikey holds the compressed point), and an Ed25519 key must not be of small
order. Any other key, or one of the wrong length,
earns no key points, with the reason "the grader can't read this key's format".
A private key never counts, and neither does a post-quantum key that carries its
private part. Both scored signals come with a reason, in the CLI text and in
`--json` under `signals.reasons` (`has_did` and `has_verification_method`). A
reason quotes a key's id only when it is plain printable text.

When a domain has no usable identity at `/.well-known/did.json`, the Index also
reads the agent card. A DID the card names counts only when it belongs to the
domain: a `did:web` on the same host (such as `did:web:example.com:agents:one`),
or a `did:key` that signed the card's `vouchCredential` about itself (its
`credentialSubject.id` is that did:key), bound to the card's plain https URL on
that domain (no user name, port, backslash or space).

The Index grades an agent only on hosts that belong to it: the domain its
registry name stands for (`com.example/weather` stands for `example.com`), or a
subdomain of it. Another host the agent lists never lends it a grade. A DID the card only mentions earns nothing, and the
reason says so.

## Checking the extra signals

`vouch grade <domain>`, the Agent Trust Index and the web grader at
grade.vouch-protocol.com all show three extra signals next to the score.

A signal shows up only when the evidence checks out. Each one comes with a
reason, in the CLI text and in `--json` under `signals.reasons`.

- **Post-quantum.** The DID document lists a well-formed ML-DSA-44 public key.
  That's a Multikey with the ML-DSA-44 multicodec, or a JWK with `kty` `AKP` and
  `alg` `ML-DSA-44`. It must be 1312 bytes, controlled by the DID and listed in
  `assertionMethod`.
- **Revocation.** The DID document has a `BitstringStatusList` service. Its
  https endpoint returns a `BitstringStatusListCredential` that:
  - is issued by the same DID,
  - is inside its validity period,
  - has an `encodedList` that decodes,
  - has an `eddsa-jcs-2022` proof that verifies against an `assertionMethod` key.
- **Agent card.** There are three values:
  - `verified`: the card's `vouchCredential` is issued by the domain's DID,
    bound to the card URL, and verifies. The card is still the one that was
    signed (from 5.1.0): change a card, and you sign it again.
    The credential counts in the card's A2A extension too, when the card lists it.
  - `declared`: the card only names a DID, or it was changed after it was signed.
  - `no`: anything else.

  `--json` adds `card_identity` with this value. `has_card_identity` is true
  only for `verified`.

The extra signals don't change the score. It stays 60 for the DID and 40 for the
key. The fix lines in the output say what was found, so you can see what to
publish next.

Every document is fetched safely with `vouch.net.ssrf.fetch_json`. It uses https
only and public addresses only, pins the connection, re-checks redirects, and
limits size and time.

## The first sweep

The first sweep took its agents from the public Model Context Protocol registry
on 10 June 2026:

- **11,680** unique agents scanned
- **157** publish a `did:web` identity that resolves, about **1.3 percent**
- **98.7 percent** cannot prove who they are at all
- **69** of those 157 also carry a usable public key, a full grade A
- the 88 that resolve a DID but carry no usable key land around a C

Most of the agents that can prove themselves are finance and oracle agents. The
ones that handle money are the first to bother with identity.

## Where to point people

- The Index: `/agent-trust-index/`
- The methodology: `/agent-trust-index/methodology/`

The takeaway for a developer: provable identity is the floor, and almost nobody
has it yet. Add a `did:web` and sign your agent's actions with Vouch Protocol,
and you're in the top 1.3 percent on day one.
