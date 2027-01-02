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
and re-checked hop by hop (none for the DID document, at most two for the
others). Each hop, its body included, gets at most 5 seconds, and one fetch at
most 15 seconds in all, redirects included. A host that is slow, breaks off or
answers with something odd counts as serving nothing; the answer is still a
grade.

When a port or a path was dropped from the domain given, the report says so in
`note`: `graded agent.example.com (the port and path are not part of this DID)`.
A domain that is not a public host name gets `400` with
`{"error": "invalid_or_missing_domain"}`. An error inside a grade gets `502`
with `{"error": "grading_failed"}`. Neither error answer is cached.

## Limits

A grade is meant to fit the Workers Free plan: 10 ms of CPU and 50 requests. So
a site may send only this much, and `vouch grade` reads the same limits the
same way:

| What | Most the grader reads | Real sizes |
| --- | --- | --- |
| DID document, agent card, status list | 32 KB each | vouch-protocol.com's DID document is 4.7 KB |
| Values in one of them (commas and brackets) | 500 | 34 in that DID document |
| Verification methods in a DID document | 8 | 3 in that DID document |
| A base58 key text | 1,800 characters | an ML-DSA-44 key written in base58 is 1,795 |
| A status list, once unzipped | 64 KB | the usual list is 16 KB |
| Status-list services fetched | the first 2 | one for revocation, one for suspension |

Anything past a limit gets a grade with the reason, for example
`DID document is larger than 32 KB` or
`DID document has more than 8 verification methods`. It is never an error.
A running grader remembers up to 64 keys it has already read, so a key is decoded and imported once, however many checks read it.

One grade makes at most 35 requests, DNS lookups included.

CPU is measured on Node, the closest stand-in for a Worker, through the whole
worker with the site and DNS stood in for:
`node agent-trust-index/grader-worker/bench/costliest-grade.mjs`. It fails
when the median of the costliest grade a site can ask for reaches 8 ms. On a
shared development machine that grade took 6 to 7.5 ms at the median, with
about 1 request in 10 over 10 ms and the slowest near 25 ms. A normal grade
took about 2.5 ms. Node runs hashing, signature checks and unzipping on helper
threads and counts them all, so a Worker's own figure can only be read after
deploying, from the CPU time the dashboard shows.
