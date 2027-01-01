# Agent Trust Index grader worker

A small Cloudflare Worker that grades one agent's trust posture. The browser
cannot fetch an arbitrary domain's `did.json` (CORS blocks it), so the live
"grade your agent" form on the Index page calls this worker, which resolves the
DID server-side and returns the grade. It is a faithful port of the Python
`vouch grade` scoring, so the CLI and the web form give the same result.

No secrets, no storage. It only reads public `.well-known` documents.

## Endpoints

- `GET /grade?domain=example.com` returns the JSON report
  (`grade`, `score`, `signals`, `fixes`).
- `GET /badge?domain=example.com` returns an SVG badge.

CORS is open (`*`) because the responses are public and carry no secrets.

## Deploy

```bash
cd agent-trust-index/grader-worker && npx wrangler login && npx wrangler deploy
```

`wrangler.toml` already routes the custom domain `grade.vouch-protocol.com`,
the default the website form points at. The workers.dev URL stays available
too. `npx wrangler deploy --dry-run` builds the worker without publishing it.

## Point the website at it

The form reads `NEXT_PUBLIC_GRADER_ENDPOINT` at build time and falls back to
`https://grade.vouch-protocol.com`. If you deploy to the workers.dev URL instead
of the custom domain, set that env var before the website build:

```bash
NEXT_PUBLIC_GRADER_ENDPOINT="https://vouch-grader.<your-subdomain>.workers.dev" \
  npm --prefix website run build
```

## Signals

The score is 60 points for a resolvable did:web and 40 for a usable
verification method. Every signal comes from `evidence.js`, the same checks as
`vouch/profiles/reputation/grade.py`, and each one carries its reason in `signals.reasons`:

- `has_did`: the document at `/.well-known/did.json`, fetched without following
  redirects, names `did:web:<domain>` as its `id`. A document with another `id`,
  or with none, is not this DID's document, and nothing in it is counted.
- `has_verification_method`: that document has a verification method holding a
  public key as a JWK or a Multikey. Post-quantum keys (ML-DSA-44,
  SLH-DSA-SHA2-128s) count the same as Ed25519 keys.
- `pq_ready`: a well-formed ML-DSA-44 public key (a base64url `u` Multikey with
  the ML-DSA-44 multicodec, or a JWK with kty `AKP` and alg `ML-DSA-44`),
  controlled by the DID and listed in `assertionMethod`.
- `has_revocation`: a `BitstringStatusList` service whose https endpoint returns
  a BitstringStatusListCredential issued by the same DID, inside its validity
  period, with an `encodedList` that decodes and an `eddsa-jcs-2022` proof that
  verifies against an `assertionMethod` key of the DID document.
- `card_identity`: `verified` when the agent card's `vouchCredential` is issued
  by the domain's DID, bound to the card's `url`, carries the digest of the card
  as it is now (`cardDigest`), and verifies against that DID document;
  `declared` when the card only names a DID, or was changed after it was
  signed; `no` otherwise. A card
  that lists the Vouch Protocol A2A extension has its credential there.
  `has_card_identity` is true only for `verified`.

The shared vectors in `test-vectors/grade/` pin the signals, the reasons and the
score for both implementations:

```bash
node --test agent-trust-index/grader-worker/test/
```

## Safety

The worker reads the domain the way `vouch grade` does (`normalizeDomain`,
pinned for both by `typedDomains` in the shared vector): it drops a leading
`https://`, a path and a port, and refuses IP literals, localhost and internal
names, so it cannot be pointed at private infrastructure. Every fetch, including
the status-list URLs a DID document names, goes through `guardedFetchJson`:
https only, a host whose every A and AAAA answer (looked up over DNS-over-HTTPS,
once per host for each grade) is a public address, redirects followed by hand
and re-checked hop by hop, and a size cap per document. Each hop, its body
included, gets at most 5 seconds, and one fetch at most 15 seconds in all,
redirects included. A host that is slow, breaks off or answers with something
odd counts as serving nothing; the answer is still a grade.

When a port or a path was dropped from the domain given, the report says so in
`note`: `graded agent.example.com (the port and path are not part of this DID)`.
A domain that is not a public host name gets `400` with
`{"error": "invalid_or_missing_domain"}`. An error inside a grade gets `502`
with `{"error": "grading_failed"}`. Neither error answer is cached.
