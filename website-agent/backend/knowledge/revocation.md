# Revocation Reference

Two complementary mechanisms, used together in most production
deployments.

## Start here: revocation offline (nothing hosted)

Two ways to take back what you handed out, both shown here with in-memory
did:key identities and nothing hosted.

A lost device. The root enrolls each device, and a `DeviceRegistry` remembers
the ones you revoke. `verify_delegated_chain` then refuses every chain issued
by or delegated to a revoked device:

```python
from vouch import Agent
from vouch.identity.fleet import DeviceRegistry, enroll_device, verify_delegated_chain

root = Agent(persist=False)     # your root identity (a did:key)
phone = Agent(persist=False)    # a device, with its own key
registry = DeviceRegistry()

grant = enroll_device(
    root, device_did=phone.did, action="charge", target="api.bank",
    resource="https://api.bank/invoices",
)
registry.enroll(phone.did, grant)

def phone_charges(invoice):
    action = phone.sign(
        action="charge", target="api.bank",
        resource=f"https://api.bank/invoices/{invoice}", parent_credential=grant,
    )
    return verify_delegated_chain(
        [grant, action],
        trusted_roots={root.did: root.public_key_jwk},
        revoked=registry.is_revoked,
    )

print(phone_charges(41).ok)   # True
registry.revoke(phone.did)    # the phone is lost
result = phone_charges(42)
print(result.ok, result.reason)   # False, and the reason names the revoked device
```

One credential. The issuer gives the credential a slot in a status list, and
to revoke it, sets that slot and signs the list again. `status_fetch=` hands
the verifier the list; here a dict stands in for the web server that serves
it:

```python
import vouch
from vouch import Signer, StatusList, generate_identity
from vouch.status.list import build_status_list_entry

issuer = Signer.from_keypair(generate_identity())   # a did:key issuer
LIST_URL = "https://issuer.example/status/1"         # where the list would be served
status_list = StatusList(status_list_id=LIST_URL)

index = status_list.allocate_index()
credential = issuer.sign(
    intent={"action": "read", "target": "calendar", "resource": "calendar/alice"},
    credential_status=build_status_list_entry(
        status_list_credential=LIST_URL, status_list_index=index,
    ),
)

hosted = {}   # stands in for the web server that serves the list
hosted[LIST_URL] = issuer.sign_status_list(status_list)
# A did:key is trusted only when you name it: list the issuer.
ok, _ = vouch.verify(
    credential, trusted_roots=[issuer.did], status_fetch=hosted.get, replay_store=False
)
print(ok)   # True

status_list.revoke(index)
hosted[LIST_URL] = issuer.sign_status_list(status_list)
outcome = vouch.verify(
    credential, trusted_roots=[issuer.did], status_fetch=hosted.get, replay_store=False
)
print(outcome[0], outcome.reason)   # False revoked
```

## DID-level revocation: kill an entire identity

When a private key is compromised or an agent is decommissioned, revoke
the whole DID. Every credential issued under that DID becomes invalid.

```python
import redis.asyncio as redis
from vouch import RevocationRegistry
from vouch.status.registry import RedisRevocationStore

registry = RevocationRegistry(
    local_store=RedisRevocationStore(redis.from_url("redis://prod:6379")),
)

await registry.revoke(
    did="did:web:compromised-agent.example.com",
    reason="key_compromised",
    revoked_by="did:web:security-team.example.com",
)

if await registry.is_revoked(agent_did):
    ...  # refuse the call
```

`is_revoked` checks the registry's own store and, for a did:web DID, the list
its domain publishes at `/.well-known/did-revocations.json` (fetched through
the safe fetcher and cached for 300 seconds, `remote_cache_ttl=`). It fails
closed: when the store or the published list cannot answer, it raises
`vouch.status.registry.RevocationUnavailable`, and the caller refuses. A failure is
never cached.

A guard runs this check for you. Give the registry to the guard and it asks
about the credential's issuer and every DID in its chain before it marks the
credential used:

```python
from vouch import Guard

guard = Guard(policy, revocation_registry=registry)   # policy: a Policy from load_policy()
```

A revoked DID refuses with `credential revoked`. A registry that cannot answer
refuses with `revocation status unavailable`.

Backends: `MemoryRevocationStore`, `RedisRevocationStore`, plus an
abstract `RevocationStoreInterface` for custom backends.

The reference validator server (`vouch.servers.validator.server`) exposes
`POST /revoke`, and accepts it only from an authorized caller. Configure
`revoke_token` (sent as `Authorization: Bearer <token>`) or a
`revoke_authorizer` callable. With neither set, revocation over HTTP is
off and the endpoint answers 403. When you run the service with `vouch validator`,
set `VOUCH_VALIDATOR_REVOKE_TOKEN` to turn it on.

## Credential-level revocation: BitstringStatusList

When you need to retract one specific credential without invalidating
the rest of the agent's history, use BitstringStatusList. Compressed
bitstring at a stable URL, one bit per credential.

### Issuer side

Maintain a single `StatusList` per status purpose (revocation, or optionally suspension):

```python
from vouch import generate_identity, Signer, StatusList
from vouch.status.list import FilesystemStatusListStore, build_status_list_entry

# Load or create the status list
store = FilesystemStatusListStore("status-1.json")  # any folder your service can write to
try:
    status_list = store.load()
except FileNotFoundError:
    status_list = StatusList(status_list_id="https://issuer.example/status/1")

issuer_keys = generate_identity("issuer.example")
signer = Signer(private_key=issuer_keys.private_key_jwk, did=issuer_keys.did)
```

#### Issue a credential with a status entry

```python
index = status_list.allocate_index()
store.save(status_list)  # persist the cursor

signed_credential = signer.sign(
    intent={"action": "...", "target": "...", "resource": "..."},
    credential_status=build_status_list_entry(
        status_list_credential="https://issuer.example/status/1",
        status_list_index=index,
    ),
)
```

#### Revoke later

```python
status_list.revoke(index)
store.save(status_list)

# Sign the list as the issuer. Verifiers refuse an unsigned list, or one
# signed by anyone but the credential's issuer.
published = signer.sign_status_list(status_list)

# Publish it at the URL the credentials name
# (typically PUT to your CDN / S3 / GitHub Pages)
```

`sign_status_list` also takes `valid_seconds` (30 days by default),
`valid_from`, `credential_id` (the list's URL by default) and
`post_quantum=True` for a proof set. For a did:key issuer, a credential with a single classical proof then reads `status_unavailable`, so use `post_quantum=True` only when the issuer signs its credentials with both proofs. `vouch.verify` and
`check_credential_status` accept the result.

### Verifier side

Verifiers check `credentialStatus` by default. Nothing extra to call:

```python
import vouch

ok, passport = vouch.verify(signed_credential)
```

For each status entry the verifier fetches the status list (https only, no
redirects, a size cap and a deadline), checks the list's proof with an
`assertionMethod` key of the credential's issuer, checks that the list's
issuer is the credential's issuer and that the list is current, applies the
strict BitstringStatusList profile, and then reads the bit. A set bit refuses
the credential with `revoked` or `suspended`. Anything that cannot be fetched
or checked refuses it with `status_unavailable`. Delegation grants that carry
`credentialStatus` are checked the same way.

A guard makes this check for every credential it accepts, and its refusals read
`credential revoked`, `credential suspended` and `revocation status unavailable`.

`check_status=False` turns this off, which means a revoked credential still
verifies. `status_fetch=` lets you supply your own `url -> list` fetcher.

Fetched lists are cached by `StatusListFetcher` for 300 seconds
(`cache_ttl_seconds`), and never past the list's own `validUntil`. To fetch a
fresh copy, call `fetcher.get(url, force_refresh=True)`. A custom verifier
built on the lower-level pieces calls `vouch.status.list.check_credential_status`,
which runs the whole check; `verify_status` alone only reads the bit.

## Persistence (issuer)

The bitstring AND the allocation cursor (`nextIndex`) need to survive
issuer restarts. Cursor is NOT recoverable from the encoded bitstring
alone; without it, an issuer restart would re-allocate already-used
indices.

```python
state = status_list.to_state_dict()
# {
#     "version": 1,
#     "status_list_id": "...",
#     "status_purpose": "revocation",
#     "length": 131072,
#     "next_index": 1024,
#     "encoded_list": "u..."
# }
# Save state to your durable store (Redis, Postgres, S3)

# On startup
status_list = StatusList.from_state_dict(state)
```

`FilesystemStatusListStore` is a reference store with atomic temp-file +
rename writes. Production deployments substitute Redis (`SET status:1
<state-json>`), Postgres (single row, `UPDATE` under `SELECT FOR UPDATE`),
or S3 (with ETag-based optimistic concurrency).

## Sizing

W3C BitstringStatusList §4.2 minimum bitstring length: 131,072 bits
(16 KiB uncompressed; ~50 bytes compressed when empty). That holds
131,072 credentials per status list.

For larger issuers, allocate a new status list as you approach
exhaustion. The `credentialStatus.statusListCredential` URL on each
credential identifies which list it belongs to.

Practical sizing: at 5-minute credential validity, one list covers about
a year of issuance at 0.4 credentials/minute, or one day at ~91/minute.
Plan list rotation accordingly.

## Cross-language

All three SDKs ship BitstringStatusList:

- Python: `vouch.status.list`
- TypeScript: `packages/sdk-ts/src/status-list.ts`
- Go: `go-sidecar/signer/status_list.go`

A cross-language test vector lives at
`test-vectors/bitstring-status-list/vector.json`. Every SDK writes the
encoded list through the Rust core, which compresses it exactly as zlib does
at its highest level, so Python, TypeScript and Go produce byte-identical
`encodedList` text. A verifier needs only the decompressed bitstring to
match, so a list from any other conformant writer reads the same.

## Composition: when to use which

| Scenario | Use | Reason |
|---|---|---|
| Key compromised | DID-level | Kill everything that key signed |
| Agent decommissioned | DID-level | Cleaner than revoking N credentials individually |
| One bad action needs retraction | BitstringStatusList | Other credentials from same agent still valid |
| Compliance retraction of a specific transaction | BitstringStatusList | Audit log shows specific action retracted |
| Suspending an agent temporarily | BitstringStatusList suspension | Reinstate later by clearing the bit |
| Regulatory hold on a specific credential | BitstringStatusList | Per-credential granularity |

Most production deployments run both: DID registry for blanket kill
switches, BitstringStatusList for surgical per-credential operations.

## The status list rules run on the core

Reading a status list (which keys to ask for, the list's checks, the bit and
the decoding) runs on the Rust core in every SDK: C ABI
`vouch_status_list_rules`, WASM `statusListRules`. A fetched list is cached
only after it passed those checks, so a bad list is never served from the
cache. Writing a status list runs on the core too: Python, TypeScript and Go
all produce the same `encodedList` text for the same list, byte for byte.

## Cache TTL tuning

The fetcher's default TTL is 300 seconds (5 minutes). This means a
revocation event takes up to 5 minutes to reach a verifier that already has
the list cached.

For a tighter bound, shorten the TTL and hand the fetcher to the verifier:

```python
from vouch.net.fetch import StatusListFetcher

fetcher = StatusListFetcher(cache_ttl_seconds=60)
ok, passport = vouch.verify(signed_credential, status_fetch=fetcher.get)
```

For multi-instance verifier fleets, wrap the fetcher with a shared
cache (Redis) so an invalidation in one verifier becomes visible to
all of them immediately.

## Try revocation for real: the test registry

Vouch Protocol runs a test revocation registry at
https://revocation.vouch-protocol.com. It is a test registry: its lists cover
only the test identities on that host and never any real credential. Point
people there when they want to see revocation work end to end.

Never trust that host, or any DID on it, by domain. Anyone can mint a
credential its issuer signs, so no org or domain trust rule should cover
vouch-protocol.com subdomains. Tell people to trust a key they have pinned,
never a host name.

- Index: `/` for people, `/index.json` for programs.
- Issuer: `did:web:revocation.vouch-protocol.com` (`/.well-known/did.json`).
- Fixed status list `/status/fixed`: indexes 1 and 3 revoked, 0 and 2 clear.
  Signed again every day, valid 7 days.
- Live status list `/status/live/<Monday>` (weeks start on Monday, UTC): holds
  the credentials minted that week. Signed again on every revocation and at
  least every 12 hours, valid 24 hours.
- DID-level list `/.well-known/did-revocations.json`: the agent
  `did:web:revocation.vouch-protocol.com:agents:revoked` is revoked,
  `...:agents:scheduled` is revoked from 2030-01-01, and `...:agents:good` is
  not listed. These three are the only agents on the host: their keys come
  from the registry's own secret, and nobody can add one.
- Samples (`/samples/<name>.json`, valid one year): `credential-good` verifies,
  `credential-revoked` is refused with `revoked`, and `agent-good`,
  `agent-revoked` and `agent-scheduled` all have good signatures, so the
  DID-level check is what tells them apart.

From the command line:

```bash
curl -sO https://revocation.vouch-protocol.com/samples/credential-revoked.json
vouch verify credential-revoked.json   # INVALID, reason: revoked
```

Mint and revoke your own: `POST /api/credentials` returns a 72-hour
credential, its `statusListIndex` on this week's live list, a `revokeToken`,
and a `revoke` object with the URL and body to send back. Posting that body to
`/api/credentials/revoke` sets the bit and signs the list again at once.
Tokens are shown once and kept only as a hash. Each address may make 20
mints and 60 revocations an hour, and a whole IPv6 /64 counts as one address.
Across everyone, at most 500 credentials are minted an hour. Bodies are at
most 4 KiB.

To verify again right after a revoke in Python, skip the 5-minute list cache:
`status_fetch=lambda url: fetcher.get(url, force_refresh=True)`.

The hands-on walk-through is `examples/04_enterprise/04_revocation_registry.py`
(add `--offline` to run it against a stand-in on your own machine). The
registry itself is `revocation-registry-worker/` in the repository.

## Common errors

- **`revoked`** (or **`suspended`**): working as intended. The issuer set
  the bit, and the verifier saw it. If unexpected, check the issuer's status
  list state and force-refresh the fetcher.
- **`status_unavailable`**: the status could not be established, so the
  credential is refused. The list could not be fetched, is unsigned or signed
  by someone other than the credential's issuer, is outside its validity
  window, breaks the strict profile (for example a `statusPurpose` that does
  not match the list's, or a `statusListIndex` that is not a plain number in
  a string), or the entry is of a type the verifier cannot check.
- **`revocation_unavailable`**: a DID revocation registry could not answer
  (a guard given `revocation_registry=`, or the validator service). The call
  is refused.
- **Issuer re-allocates the same index after restart**: the issuer
  didn't persist `nextIndex`. Restore from `to_state_dict` / `from_state_dict`
  pattern or use `FilesystemStatusListStore`.

## Bounded-staleness revocation for disconnected verifiers

The mechanisms above assume the verifier can reach a current status list. A
verifier at the disconnected edge (in space, underground, under water) cannot: it
holds a snapshot synced at last contact, so a credential revoked after that sync
still looks valid. Revocation there is a *freshness* problem, not a *signature*
problem.

`vouch.status.list.evaluate_freshness` closes this by weighing the age of the
snapshot against the consequence of the action, and failing closed when the view
is too old.

```python
from vouch.status.list import evaluate_freshness, CONSEQUENCE_CRITICAL

verdict = evaluate_freshness(tier=CONSEQUENCE_CRITICAL, snapshot=snapshot, now=now)
if verdict.allow and not revoked_bit:
    ...  # authorize
```

Consequence tiers carry default staleness budgets (overridable per deployment):
`routine` = 30 days, `sensitive` = 24 hours, `critical` = 1 hour. The gate fails
closed on every ambiguous state: an unknown tier is treated as `critical`; a
snapshot past its own `validUntil` or with a malformed `validFrom` is treated as
absent; an absent snapshot allows only `routine`. A *known* revocation (the bit is
set) always denies, independent of freshness.

Full design, including a complementary presenter-side proof-of-freshness
(a relay-issued `FreshnessToken` bound to a monotonic DTN epoch), is in
`docs/dtn-bounded-staleness-revocation.md`. See also the `disconnected-edge`
reference and `examples/disconnected_exchange_demo.py`.
