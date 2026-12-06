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
    bound to the card URL, and verifies.
  - `declared`: the card only names a DID.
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
