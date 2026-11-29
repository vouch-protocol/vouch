# Vouch conformance worker

Cloudflare Worker that turns Vouch conformance from a self-declared claim into a
Vouch-verified, re-checkable result. It issues fresh per-session challenges,
re-checks submitted responses server-side with the canonical Vouch core (WASM),
derives the level, mints a signed `VouchConformanceCredential`, and serves the
badge. Because the worker recomputes every expected answer, a transcript cannot
be faked by replaying the public test vectors.

## Endpoints

- `POST /conformance/session` , body `{ implementation: { name, repo, commit, did?, publicKeyB64 }, levelRequested? }` returns `{ sessionId, expiresAt, challenges }`.
- `POST /conformance/session/{id}/submit` , body `{ responses: [{ challengeId, output }] }` returns `{ levelAchieved, checks, badgeUrl, verifyUrl, credential }`.
- `GET /conformance/{id}` , the stored result and signed credential, for re-verification.
- `GET /conformance/{id}/badge.svg` , the badge.

Checks re-checked today, L1 and L2. Every answer is tied to its session, and no
constant answer passes.

L1:

- canonicalization: the bytes must equal the core's RFC 8785 output for fresh
  random JSON.
- sign_verify: a credential over exactly the challenge intent (its target is
  fresh per session), issued by the registered DID, signed by the registered key
  for `assertionMethod`, dated inside this session and valid now.
- validity_window: four credentials in a random order (one current, one expired,
  one not yet valid, one altered after signing). Each must be classified, and
  only the current one is valid.
- nonce_replay: three credentials presented in a random sequence with repeats.
  The answer is `{ "accepted": [true, true, false, ...] }`, one entry per
  presentation: accepted the first time, refused on every repeat.

L2:

- revocation: a BitstringStatusList credential for the challenge's list id,
  issued and signed by the implementation, whose entries name the challenge's
  indices. The core then reads the revoked index as revoked and the other as
  active.
- delegation_narrowing: a child over the narrowed intent, signed by the
  implementation, whose one-link chain embeds the signed parent grant unchanged.
  The grant's signature is checked and the step must narrow under the core's
  chain validator. Register a DID, since the grant names it as the delegatee.
- sidecar_allow_deny: the allowed intent signed (same rules as sign_verify), the
  denied one refused with a reason.
- audit_trail: every entry records the action it was given, in order, and every
  entry hash and chain link recomputes from the raw entries.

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
