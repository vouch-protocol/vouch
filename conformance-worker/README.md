# Vouch conformance worker

Cloudflare Worker that turns Vouch conformance from a self-declared claim into a
Vouch-verified, re-checkable result. It issues fresh per-session challenges,
re-checks submitted responses server-side with the canonical Vouch core (WASM),
derives the level, mints a signed `VouchConformanceCredential`, and serves the
badge. Because the worker recomputes every expected answer, a transcript cannot
be faked by replaying the public test vectors.

A conformance credential proves that the named implementation answered every challenge correctly in that session. The repository and commit it names are as the client reported them; the worker does not check them independently.

## Endpoints

- `POST /conformance/session` , body `{ implementation: { name, repo, commit, did?, publicKeyB64 }, levelRequested? }` returns `{ sessionId, expiresAt, challenges }`.
- `POST /conformance/session/{id}/submit` , body `{ responses: [{ challengeId, output }] }` returns `{ levelAchieved, checks, badgeUrl, verifyUrl, credential }`.
- `GET /conformance/{id}` , the stored result and signed credential, for re-verification.
- `GET /conformance/{id}/badge.svg` , the badge.

Checks re-checked today, L1 and L2. Every answer is tied to its session, and no
constant answer passes.

L1:

- canonicalization: the bytes must equal the core's RFC 8785 output for fresh
  random JSON with floats and exponents, non-ASCII and astral characters,
  escapes and control characters, and objects inside arrays.
- sign_verify: a credential over exactly the challenge intent (its target is
  fresh per session), issued by the registered DID, signed by the registered key
  for `assertionMethod`, dated inside this session and valid now.
- validity_window: six credentials in a random order that all look alike: two
  current, one altered after signing, one that names a key it was not signed
  with, one that expired an hour ago and one that starts in an hour. Only a
  verifier that checks each signature against the given key and each window
  against its clock classifies them all.
- nonce_replay: `{ presentations: [{ credential, publicKeyB64 }], sequence }`,
  valid and invalid credentials presented in a random sequence with repeats.
  The answer is `{ "accepted": [...] }`, one entry per presentation: a valid
  credential accepted the first time only, an invalid one never.

L2:

- revocation: a BitstringStatusList credential for the challenge's list id,
  issued and signed by the implementation, whose entries name the challenge's
  indices. The core then reads the revoked index as revoked and the other as
  active.
- delegation_narrowing: a child over the narrowed intent, signed by the
  implementation, whose one-link chain embeds the signed parent grant unchanged.
  The grant's signature is checked and the step must narrow under the core's
  chain validator. Register a DID, since the grant names it as the delegatee.
- sidecar_allow_deny: `{ policy, intents }`, some allowed and some not, in a
  random order. The answer is `{ "results": [...] }`, one per intent: a signed
  credential (same rules as sign_verify) for each allowed intent, and
  `{ rejected: true, reason }` with nothing signed for each other one.
- audit_trail: every entry records the action it was given, in order, and every
  entry hash and chain link recomputes from the raw entries.

The registered `did` must belong to the registered key: a did:key must encode
it (otherwise the session is refused), and with no DID the key's own did:key is
used. Any other DID cannot be checked by the worker, so the minted credential
leaves it out and names the repository instead.

Every content rule of an answer (issuer, registered DID, a window dated in this
session, the challenge's intent or list) is checked before its signature, and
every failed check reports the same detail, so the worker cannot be used to
learn whether some other credential's signature is good. One client address
may open 20 sessions an hour.

L3 challenges reuse the same shape.

## Local check

```
npm install
node smoke.mjs
```

The smoke test runs the whole loop (issue, honest responses, re-check, mint,
verify) plus a cheating implementation that must be denied a level.

## Deploy

See the Cloudflare setup steps in the pull request / chat. In short: create the
KV namespace and set its id in `wrangler.toml`, set the issuer seed as a secret,
then `wrangler deploy`.
