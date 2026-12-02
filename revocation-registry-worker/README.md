# Test revocation registry worker

This Cloudflare Worker runs the Vouch Protocol test revocation registry at
`https://revocation.vouch-protocol.com`. It is a test registry: its lists cover
only the test identities on this host and never any real credential.

It gives developers a live place to try revocation:

- a credential that is good and one that is revoked, to see a verifier tell them apart;
- three test agents on a DID-level revocation list (one listed, one scheduled, one clear);
- a credential you mint yourself, then revoke with the token you were given.

The index for people is `GET /`, and the same for programs is `GET /index.json`.
Every page, the DID document's services and every sample say it is a test registry.

## Never trust it by domain

Anyone can get a credential this registry's issuer signs. So never trust this
host, or any DID on it, by domain. No org or domain trust rule should cover
`vouch-protocol.com` subdomains: a rule that grants something to
`vouch-protocol.com` and also matches its subdomains would grant it to every
credential minted here. Trust a key you have pinned, never a host name.

## Endpoints

| Method and path | What it serves |
|---|---|
| `GET /` | The index, as an HTML page |
| `GET /index.json` | The index for programs: issuer, lists, samples with expected outcomes, API, how to try it |
| `GET /.well-known/did.json` | DID document of `did:web:revocation.vouch-protocol.com` (Ed25519 `#key-1`, a BitstringStatusList service) |
| `GET /status/fixed` | Fixed status list: indexes 1 and 3 revoked, 0 and 2 clear. Signed again every day, valid 7 days |
| `GET /status/live/<Monday>` | This week's (or last week's) live list. Signed again on every revocation and at least every 12 hours, valid 24 hours |
| `GET /.well-known/did-revocations.json` | DID-level list in the format `RevocationRegistry.export_for_wellknown` writes |
| `GET /agents/<name>/did.json` | A test agent's DID document: `good`, `revoked` or `scheduled` |
| `GET /samples/index.json` | The pre-issued samples and what a verifier should see for each |
| `GET /samples/<name>.json` | `credential-good`, `credential-revoked`, `agent-good`, `agent-revoked`, `agent-scheduled` (valid one year) |
| `POST /api/credentials` | Mints a 72-hour credential on this week's live list and returns it with a `revokeToken` |
| `POST /api/credentials/revoke` | `{ statusListCredential, statusListIndex, revokeToken }` sets the credential's bit |

The mint answer carries a `revoke` object with the URL and body to send back,
so revoking is one POST.

The three test agents are the only identities on the host besides the issuer.
Their keys come from the Worker secret, and nobody can add an agent.

Weeks start on Monday, UTC. A credential minted late on a Sunday stays valid
into the next week, so this week's and last week's lists are both served.

## How it works

One Worker secret, `REVOCATION_SEED_B64`, holds 32 random bytes. Every key is
derived from it with HKDF-SHA-256 (salt `vouch-revocation-registry/v1`, info
`vouch-revocation/issuer`, `vouch-revocation/agent/good`, `.../revoked`,
`.../scheduled`, and `vouch-revocation/rate-limit` for the HMAC key described
below). The canonical Vouch Protocol core (`@vouch-protocol-official/core-wasm`)
signs every document.

- `lib.js`: the documents, the status list encoder, key derivation, tokens and input checks. No Cloudflare code.
- `app.js`: the routes.
- `registry.js`: the Durable Object, with two kinds of instance. One per week
  holds that week's live list: which indexes are handed out, which are
  revoked, the hash of each revoke token, the signed list and the key that
  signed it, and how many credentials were minted that week and that hour.
  One per client counts that client's requests for the current hour. Every
  operation runs inside `blockConcurrencyWhile`, so counting a request,
  handing out an index and setting a bit are atomic.
- `worker.js`: loads the core and wires the two together.

Before any status list is served, the Worker reads it back with the core's
`checkCredentialStatus`. A freshly signed list must also decode to exactly the
bits it was made from, and the core must read the changed index, the first and
last index, and the first set bit as the bitstring says.

A mint happens inside the week's Durable Object, in this order: check the
limits, pick a free index, get the current list, sign the credential, verify
it, and read its index on the list. Only when all of that passes is anything
stored. So a mint that fails never uses up an index.

Each stored list keeps the verification method and public key that signed it.
A stored list is reused only while that signer is the current key, the list is
under 12 hours old and inside its window, and (when it is read back from
storage) it passes the core's check again. Otherwise it is signed again from
the stored bits. So after the secret is rotated, the very next request gets a
list signed with the new key.

The fixed list and the samples are deterministic for their day and month, so
every copy of the Worker serves the same bytes. Like the live lists and live
credentials, they start 5 minutes before the moment they stand for (00:00 UTC,
or the first of the month), so a verifier whose clock runs a little behind
still accepts them. The DID-level list names only the three pre-issued agents,
so the Worker writes it itself, serves it with a 60-second cache lifetime, and
no request for it reaches a Durable Object.

## Security boundary

- **What it can sign for.** Only `did:web:revocation.vouch-protocol.com` and the
  three agent DIDs under it. Its key is in no trusted-roots list and holds no
  root delegation, so a signature from this host stands for the test registry
  and nothing else. Anyone can mint a credential its issuer signs, which is why
  it must never be trusted by domain (see above).
- **The secret.** The 32-byte seed lives only as a Worker secret. To rotate it,
  run the same `openssl rand -base64 32 | wrangler secret put REVOCATION_SEED_B64`
  line again, then pin the new key. Every derived key changes with it, and the
  live list is signed with the new key on the next request. While the new
  secret rolls out, a request that meets an older copy answers 503 with
  `Retry-After: 5` and changes nothing. The weekly live check compares the
  served key with the pinned one.
- **The Cloudflare account and the `vouch-protocol.com` zone** decide what the
  DID documents say, so both stay behind two-factor sign-in and a scoped API
  token.
- **Revoking needs the token.** Each revoke token is 128 random bits, shown once
  when you mint, stored only as its SHA-256 hash, and compared in constant time.
  A wrong token and an index nobody minted get the same answer.
- **Fresh answers.** The fixed list is valid 7 days and the live list 24 hours,
  and the live list is signed again the moment a credential on it is revoked.
- **Its own host.** The DID-level list sits at this host's own
  `.well-known/did-revocations.json`, so it answers only for DIDs on this host.
- **Calls out to nothing.** The Worker fetches no URL a caller names.
- **Bounded input.** Bodies are JSON of at most 4 KiB. Indexes, tokens and
  list URLs must match their exact formats.
- **Bounded use.** Each client may make 20 mints and 60 revocations an hour. A
  client is one IPv4 address, or one IPv6 /64, since a single IPv6 user holds a
  whole /64. The counts live in that client's own Durable Object, so parallel
  requests cannot slip past them. Across every client, at most 500 credentials
  are minted an hour and 100,000 a week. 500 an hour for every hour of a week
  is 84,000, so no flood can use up a week's credentials: at worst it uses up
  one hour's. A week's state is deleted 16 days after its Monday.
- **No personal data.** No accounts and no free text. A client's requests are
  counted in a Durable Object named by an HMAC of its address (or /64), keyed
  from the Worker secret, so the address cannot be read back from the name. The
  object stores two counts and the hour, and is deleted when the hour is over.

## A rate-limit rule in front (recommended)

The Worker's own limits are the main control. A Cloudflare rate limiting rule
stops a flood before it reaches the Worker at all, and so before it costs CPU.
In the Cloudflare dashboard, open the `vouch-protocol.com` zone, then Security,
then WAF, then Rate limiting rules, and add one rule:

- When incoming requests match: URI path starts with `/api/credentials`. Only
  this registry serves that path, so the rule leaves the other `/api/` routes on
  the zone alone. Where your plan offers the hostname field, also match
  hostname equals `revocation.vouch-protocol.com`.
- With the same characteristics: IP.
- When the rate exceeds 10 requests in 10 seconds, block for 10 seconds.

That fits the Free plan's one rule. On a paid plan, a longer period (for
example 60 requests in 10 minutes) matches the Worker's hourly limits more
closely.

## CPU and the Workers plan

The first request a fresh copy of the Worker serves derives the keys and signs
and checks the fixed list and the samples. That takes roughly 40 to 90 ms of
CPU when measured in Node, most of it loading the WebAssembly core, which the
Workers runtime does when the script starts rather than inside a request. Later
requests take about 1 to 2 ms, and signing a week's live list again takes about
5 to 7 ms. The Workers Free plan allows 10 ms of CPU per request, so on Free:
deploy, then run `python scripts/revocation_registry_check.py`. If a request
fails with Cloudflare error 1102 (CPU limit exceeded), move the account to the
Workers Paid plan, which allows far more.

## Test

```
npm ci
```

```
node --test test/
```

```
node smoke.mjs
```

`test/` covers the documents, the self-check, tokens, the rate limits, seed
rotation and the Durable Object, with an in-memory storage stand-in
(`stubs.mjs`). `smoke.mjs` runs the whole loop through the routes: index,
samples, mint, verify, revoke, verify, the limits for one IPv6 /64, and a seed
rotation.

`node fixtures.mjs --write` refreshes `test/fixtures.json`, the snapshot the
Python tests (`tests/test_revocation_registry.py`) read. It uses the published
test seed in `stubs.mjs` and the host `revocation.example`.

## Deploy

From this folder, one command at a time:

```
npm ci
```

```
openssl rand -base64 32 | wrangler secret put REVOCATION_SEED_B64
```

The seed goes straight from `openssl` into the Worker secret, so it is never
shown or saved anywhere else. If the Worker does not exist yet, wrangler
creates it.

```
wrangler deploy
```

This creates the Durable Object, the custom domain `revocation.vouch-protocol.com`
and the Worker. Then, from the repository root (with Vouch Protocol installed,
`pip install -e .`), pin the key it serves:

```
python scripts/revocation_registry_check.py --pin
```

That writes the key into `expected-key.json`, which the weekly live check
(`.github/workflows/revocation-registry-live.yml`) compares against. Then add
the rate limiting rule above.
