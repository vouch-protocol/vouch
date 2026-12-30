# Revocation Reference

Revocation is how you take back trust you handed out. Use it when a key is
stolen, a device is lost, an agent is retired, or one credential should stop
working.

Think of a building pass. You can cancel one visitor's day pass, or you can
cancel everything a lost master key ever opened.

Vouch Protocol has two ways to do this, and most production setups use both:

- **DID-level revocation** cancels a whole identity, and every credential it
  ever issued.
- **Credential-level revocation** (BitstringStatusList) cancels one credential
  and leaves the rest alone.

## Stop an agent, or take back a grant: `vouch revoke`

One command. It counts from the next call on, with no restart.

**At your own server.** Run it in the folder that holds the server's
`vouch-policy.json`:

```bash
vouch revoke did:key:z6Mk...   # stop this agent
vouch revoke grant.json        # or stop one grant, and every grant made from it
vouch revoke                   # list what is stopped
vouch revoke --undo did:key:z6Mk...   # let it in again
```

- Stopping an agent refuses every call it signs, and every call under a grant
  it gave or was given.
- A heartbeat vitals service can be stopped in the same way. A guard then takes no
  live pass from it.
- An escrow can be stopped too. The intent seals it witnessed then no longer
  count. Use the `did:key` of its key: that works under any name it takes.
- An authority can be stopped too. What it says about an agent then no longer
  counts, and neither does what it said before. If only that authority had
  suspended an agent, or ended its grants, stop that agent yourself.
- The list is a small file next to the policy, `vouch-revoked.json`. The guards
  in Python, TypeScript and Go read it at each call, and so do the sidecar and
  the MCP signer.
- Once there is a list, a missing or damaged one refuses every call, so nobody
  gets back in by accident.
- The first `vouch revoke` makes the list and prints the file it made and
  where it is. If you had a revoked list before, keep using it with
  `vouch revoke --list OLD-LIST.json` (that list's place). The new entry moves
  into it.
- Several servers can read one list. In the folder of the first server's
  policy, run `vouch revoke --list /srv/vouch/vouch-revoked.json --new-list`,
  which makes the file. For each other server, run it in that server's folder,
  without `--new-list`. Then start each of these servers again, once, the first
  one too. The command writes the file's path in the policy, as
  `checks.revokedList`. Whoever is stopped at one of the servers is then
  stopped at all of them. The servers must run as one user, or root must own
  the list and every policy.
- In a container, mount the folder the policy is in and not the file alone:
  `-v "$PWD:/policy:ro" -e VOUCH_POLICY=/policy/vouch-policy.json`. Run
  `vouch revoke` in that folder, outside the container. In Kubernetes, put both
  files in the ConfigMap.
- If each release gets a new folder, keep the list outside it, in the same way.
  Then put the line the command wrote, `checks.revokedList`, in the policy in
  your repository too. A release whose policy lacks that line does not read the
  list, and lets in everybody on it.
- A list outside the policy's folder has to be mounted into a container too, at
  the same path: `-v /srv/vouch:/srv/vouch:ro`.
- A policy written in code has no folder, so it has no list. Save it as
  `vouch-policy.json`, or give it the full path of a list that another server
  keeps.
- A call the server already let through runs to its end. The next one is
  refused.

**From code (new in 4.5.0).** The server's owner can do the same from Python:

```python
from pathlib import Path

from vouch import Guard

guard = Guard("vouch-policy.json")
guard.revoke("did:key:z6Mk...")    # stop this agent, and everything under it
guard.revoke(Path("grant.json"))   # or stop one grant (the object, or its file as a Path)
guard.unrevoke("did:key:z6Mk...")  # let it in again
guard.revoked()                    # who is stopped now
```

- Text is always an agent's DID. A grant's file is given as a path, such as
  `Path("grant.json")`, so a file can never stand in for an agent.
- A script with no guard uses `vouch.policy.revoke(what, policy="vouch-policy.json")`,
  `vouch.policy.unrevoke(...)` and `vouch.policy.revoked(policy=...)`.
- These calls change the same list as `vouch revoke`. Every guard reads it
  again on each call, so a change counts from the next call on, in every
  process.
- Each answer says what was stopped, the list file, whether it changed, and
  the call that undoes it. Printing it shows what the terminal would say.
- A guard whose policy was given in code has no list, and says so: "This
  guard's policy is in memory, so it has no revoked list. Give the policy as
  a file, or name a list with checks.revokedList."
- A grant that already ended needs nothing: "Nothing to do: that grant ended
  <time>, so no server accepts it now."
- Only the server's owner can do this. No MCP tool, sidecar route or remote
  call reaches these calls, so an agent cannot let itself back in. Only the
  user who owns the list file can change it.
- A grant's place in a status list you publish stays with `vouch revoke` on
  the computer that gave the grant (below).
- The other SDKs use the same three names: TypeScript (in Node), Go, Rust,
  C++, .NET, Java and Swift.

**On every server at once.** Give the grant a place in a list you publish on
your website:

```bash
vouch delegate --to did:key:z6Mk... --action read --resource reports \
  --status-list https://yourcompany.com/status/agents.json --out grant.json
```

The command makes the list, signs it, and says which file to put on your web
server. Every server that checks the grant reads the list there. To take the
grant back later, on the same computer:

```bash
vouch revoke grant.json
```

Put the file it names on your web server again. Servers look again after five
minutes at most.

- `vouch revoke did:key:z6Mk...` takes back every grant you gave that agent
  this way.
- A published list is good for 30 days. `vouch revoke --refresh` signs it
  again. A server refuses the grants in a list that is out of date. A rule with
  the tier `sensitive` wants a list signed in the last day, and `critical` in
  the last hour.
- What you take back in a published list stays taken back. For a new start,
  give the agent a new grant.
- If you put your `~/.vouch` folder back from a backup, run
  `vouch revoke --refresh`. It reads the list on your website first, so whoever
  that list stops stays stopped. A policy in that folder has a list of its own
  next to it: stop again whoever you stopped there after the backup.
- Guards in Python and TypeScript fetch the list by themselves. A Go server
  gives its guard the function that fetches it,
  `signer.WithGuardStatusFetcher(fetch)`. Without one it refuses a grant that
  names a list.

## Start here: revocation offline (nothing hosted)

Here are both ways to take back what you handed out. Both use in-memory
did:key identities, with nothing hosted.

**A lost device.** It works like this:

1. The root (your main identity) enrolls each device.
2. A `DeviceRegistry` remembers the devices you revoke.
3. `verify_delegated_chain` then refuses every chain issued by, or delegated
   to, a revoked device.


```python
from vouch import AgentIdentity
from vouch.identity.fleet import DeviceRegistry, enroll_device, verify_delegated_chain

root = AgentIdentity(persist=False)     # your root identity (a did:key)
phone = AgentIdentity(persist=False)    # a device, with its own key
registry = DeviceRegistry()

grant = enroll_device(
    root, device_did=phone.did, action="charge", target="api.bank",
    resource="https://api.bank/invoices",
)
registry.enroll(phone.did, grant)
# A did:key names the Ed25519 key alone: pin each post-quantum (ML-DSA) key.
mldsa_keys = {who.did: who.signer.public_key_mldsa_multikey() for who in (root, phone)}

def phone_charges(invoice):
    action = phone.sign(
        action="charge", target="api.bank",
        resource=f"https://api.bank/invoices/{invoice}", parent_credential=grant,
    )
    return verify_delegated_chain(
        [grant, action],
        trusted_root={root.did: root.public_key_jwk},
        revoked=registry.is_revoked,
        mldsa_key_resolver=mldsa_keys.get,
    )

print(phone_charges(41).ok)   # True
registry.revoke(phone.did)    # the phone is lost
result = phone_charges(42)
print(result.ok, result.reason)   # False, and the reason names the revoked device
```

`AgentIdentity` holds an identity and signs with it.

**One credential.** It works like this:

1. The issuer gives the credential a slot in a status list (a published list
   with one slot per credential).
2. To revoke it, the issuer sets that slot and signs the list again.
3. `status_fetch=` hands the verifier the list. Here a dict stands in for the
   web server that serves it.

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
# A did:key names only the Ed25519 key, so hand over the ML-DSA one too.
mldsa = {issuer.did: issuer.public_key_mldsa()}
ok, _ = vouch.verify(
    credential, trusted_root=[issuer.did], status_fetch=hosted.get, replay_store=False,
    mldsa_key_resolver=mldsa.get,
)
print(ok)   # True

status_list.revoke(index)
hosted[LIST_URL] = issuer.sign_status_list(status_list)
outcome = vouch.verify(
    credential, trusted_root=[issuer.did], status_fetch=hosted.get, replay_store=False,
    mldsa_key_resolver=mldsa.get,
)
print(outcome[0], outcome.reason)   # False revoked
```

## DID-level revocation: kill an entire identity

Revoke the whole DID when a private key is stolen or an agent is retired.
Every credential issued under that DID stops being valid.

```python
import redis
from vouch import RevocationRegistry
from vouch.status.registry import RedisRevocationStore

client = redis.from_url("redis://prod:6379", socket_timeout=2, socket_connect_timeout=2)
registry = RevocationRegistry(local_store=RedisRevocationStore(client))

await registry.revoke(
    did="did:web:compromised-agent.example.com",
    reason="key_compromised",
    revoked_by="did:web:security-team.example.com",
)

if await registry.is_revoked(agent_did):
    ...  # refuse the call
```

`is_revoked` checks two places:

- the registry's own store, and
- for a did:web DID, the list its domain publishes at
  `/.well-known/did-revocations.json`. This is fetched through the safe fetcher
  and cached for 300 seconds (`remote_cache_ttl=`). It is JSON that names each
  member once.

It fails closed, which means "when in doubt, refuse". When the store or the
published list can't answer, it raises
`vouch.status.registry.RevocationUnavailable`, and the caller refuses. A failure
is never cached.

A guard (the check that sits in front of your service) runs this for you. Give
the registry to the guard. It then asks about the credential's issuer, and every
DID in its chain, before it marks the credential used:

```python
from vouch import Guard

guard = Guard(policy, revocation_registry=registry)   # policy: a Policy from load_policy()
```

- A revoked DID is refused with `credential revoked`.
- A registry that can't answer is refused with `revocation status unavailable`.

Backends (where the list is stored): `MemoryRevocationStore`,
`RedisRevocationStore`, plus an abstract `RevocationStoreInterface` for custom
backends.

A guard asks the list in plain blocking calls, so give it a `redis.Redis` client
with a `socket_timeout`. With an async client, or one with no timeout, the guard
does not start, and its message has the line to write. In a custom backend,
`is_revoked` may be a plain function or an async one, and it answers `True` or
`False`. Any other answer refuses the call.

The reference vitals service server (`vouch.servers.vitals.server`) offers
`POST /revoke`, and accepts it only from an authorized caller:

- Configure `revoke_token` (sent as `Authorization: Bearer <token>`) or a
  `revoke_authorizer` callable.
- With neither set, revocation over HTTP is off, and the endpoint answers 403.
- When you run the service with `vouch vitals`, set
  `VOUCH_VITALS_REVOKE_TOKEN` to turn it on.

## Credential-level revocation: BitstringStatusList

Use BitstringStatusList when you need to take back one specific credential,
and keep the rest of the agent's history valid.

It's a compressed string of bits at a stable URL, with one bit per credential.
A bit set to 1 means that credential is revoked.

### Issuer side

Keep a single `StatusList` per status purpose (revocation, or optionally suspension):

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
signer = Signer.from_keypair(issuer_keys)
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

`sign_status_list` also takes:

- `valid_seconds` (30 days by default),
- `valid_from`,
- `credential_id` (the list's URL by default), and
- `post_quantum`, on by default (the list gets one proof for each post-quantum
  key the signer holds, or the ones `suites=` names). Pass `post_quantum=False`
  for an Ed25519-only issuer.

The list and the grants of one issuer always use the same
form of proof.

`vouch.verify` and `check_credential_status` accept the result.

### Verifier side

Verifiers check `credentialStatus` by default. There's nothing extra to call:

```python
import vouch

ok, passport = vouch.verify(signed_credential)
```

For each status entry, the verifier:

1. fetches the status list (https only, no redirects, a size cap and a
   deadline),
2. checks the list's proof with an `assertionMethod` key of the credential's
   issuer,
3. checks that the list's issuer is the credential's issuer, and that the list
   is current,
4. applies the strict BitstringStatusList profile, and
5. reads the bit.

The result:

- A set bit refuses the credential with `revoked` or `suspended`.
- Anything that can't be fetched or checked refuses it with
  `status_unavailable`.
- Delegation grants that carry `credentialStatus` are checked the same way.

A guard makes this check for every credential it accepts. Its refusals read
`credential revoked`, `credential suspended` and `revocation status unavailable`.

Settings:

- `check_status=False` turns this off. That means a revoked credential still
  verifies.
- `status_fetch=` lets you supply your own `url -> list` fetcher.

Caching:

- `StatusListFetcher` caches fetched lists for 300 seconds
  (`cache_ttl_seconds`), and never past the list's own `validUntil`.
- To fetch a fresh copy, call `fetcher.get(url, force_refresh=True)`.
- A custom verifier built on the lower-level pieces calls
  `vouch.status.list.check_credential_status`, which runs the whole check.
  `verify_status` alone only reads the bit.

## Persistence (issuer)

The issuer must save two things so they survive a restart: the bitstring AND
the allocation cursor (`nextIndex`, the next free slot).

The cursor can NOT be worked out from the encoded bitstring alone. Without it,
a restarted issuer would hand out slots that are already in use.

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

`FilesystemStatusListStore` is a reference store. It writes safely by writing
a temp file and then renaming it.

In production, swap in one of these:

- Redis (`SET status:1 <state-json>`),
- Postgres (single row, `UPDATE` under `SELECT FOR UPDATE`), or
- S3 (with ETag-based optimistic concurrency).

## Sizing

The minimum bitstring length in W3C BitstringStatusList §4.2 is 131,072 bits
(16 KiB uncompressed, ~50 bytes compressed when empty). So one status list
holds 131,072 credentials.

Bigger issuers start a new status list as the current one fills up. The
`credentialStatus.statusListCredential` URL on each credential says which list
it belongs to.

In practice, at 5-minute credential validity, one list covers about a year of
issuing at 0.4 credentials/minute, or one day at ~91/minute. Plan when to start
new lists with that in mind.

## Cross-language

All three SDKs ship BitstringStatusList:

- Python: `vouch.status.list`
- TypeScript: `packages/sdk-ts/src/status-list.ts`
- Go: `go-sidecar/signer/status_list.go`

A cross-language test vector lives at
`test-vectors/bitstring-status-list/vector.json`.

Every SDK writes the encoded list through the Rust core. The core compresses it
exactly as zlib does at its highest level. So Python, TypeScript and Go produce
byte-identical `encodedList` text.

A verifier only needs the decompressed bitstring to match. So a list from any
other conformant writer reads the same.

## Composition: when to use which

Pick the tool by what went wrong:

| Scenario | Use | Reason |
|---|---|---|
| Stop an agent at your own server, now | `vouch revoke DID` | Counts from the next call, nothing to host |
| Take back a grant you gave, on every server | `vouch delegate --status-list`, then `vouch revoke grant.json` | Every server reads the list you publish |
| Key compromised | DID-level | Kill everything that key signed |
| Agent decommissioned | DID-level | Cleaner than revoking N credentials individually |
| One bad action needs retraction | BitstringStatusList | Other credentials from same agent still valid |
| Compliance retraction of a specific transaction | BitstringStatusList | Audit log shows specific action retracted |
| Suspending an agent temporarily | BitstringStatusList suspension | Reinstate later by clearing the bit |
| Regulatory hold on a specific credential | BitstringStatusList | Per-credential granularity |

Most production setups run both. The DID registry is the off switch for a
whole identity. BitstringStatusList handles one credential at a time.

## The status list rules run on the core

Every SDK reads a status list on the shared Rust core. That covers which keys
to ask for, the list's checks, the bit and the decoding. The entry points are
C ABI `vouch_status_list_rules` and WASM `statusListRules`.

A fetched list is cached only after it passed those checks. So a bad list is
never served from the cache.

Writing a status list runs on the core too. Python, TypeScript and Go all
produce the same `encodedList` text for the same list, byte for byte.

## Cache TTL tuning

The fetcher's default TTL (how long a cached copy is kept) is 300 seconds
(5 minutes). So a revocation can take up to 5 minutes to reach a verifier that
already has the list cached.

To make that window shorter, shorten the TTL and hand the fetcher to the
verifier:

```python
from vouch.net.fetch import StatusListFetcher

fetcher = StatusListFetcher(cache_ttl_seconds=60)
ok, passport = vouch.verify(signed_credential, status_fetch=fetcher.get)
```

If you run many verifier instances, wrap the fetcher with a shared cache
(Redis). Then when one verifier drops a stale copy, all of them see it at
once.

## Try revocation for real: the test registry

Vouch Protocol runs a test revocation registry at
https://revocation.vouch-protocol.com. Point people there when they want to see
revocation work end to end.

It's a test registry. Its lists cover only the test identities on that host,
and never any real credential.

Never trust that host, or any DID on it, by domain. Anyone can mint a
credential its issuer signs. So no org or domain trust rule should cover
vouch-protocol.com subdomains. Tell people to trust a key they have pinned,
never a host name.

What's on it:

- Index: `/` for people, `/index.json` for programs.
- Issuer: `did:web:revocation.vouch-protocol.com` (`/.well-known/did.json`).
- Fixed status list `/status/fixed`: indexes 1 and 3 revoked, 0 and 2 clear.
  Signed again every day, valid 7 days.
- Live status list `/status/live/<Monday>` (weeks start on Monday, UTC): holds
  the credentials minted that week. Signed again on every revocation and at
  least every 12 hours, valid 24 hours.
- DID-level list `/.well-known/did-revocations.json`:
  - the agent `did:web:revocation.vouch-protocol.com:agents:revoked` is revoked,
  - `...:agents:scheduled` is revoked from 2030-01-01, and
  - `...:agents:good` is not listed.

  These three are the only agents on the host. Their keys come from the
  registry's own secret, and nobody can add one.
- Samples (`/samples/<name>.json`, valid one year):
  - `credential-good` verifies.
  - `credential-revoked` is refused with `revoked`.
  - `agent-good`, `agent-revoked` and `agent-scheduled` all have good
    signatures, so the DID-level check is what tells them apart.

From the command line:

```bash
curl -sO https://revocation.vouch-protocol.com/samples/credential-revoked.json
vouch verify credential-revoked.json   # INVALID, reason: revoked
```

To mint and revoke your own:

1. `POST /api/credentials`. It returns a 72-hour credential, its
   `statusListIndex` on this week's live list, a `revokeToken`, and a `revoke`
   object with the URL and body to send back.
2. Post that body to `/api/credentials/revoke`. It sets the bit and signs the
   list again at once.

Limits:

- Tokens are shown once, and kept only as a hash.
- Each address may make 20 mints and 60 revocations an hour. A whole IPv6 /64
  counts as one address.
- Across everyone, at most 500 credentials are minted an hour.
- Bodies are at most 4 KiB.

To verify again right after a revoke in Python, skip the 5-minute list cache:
`status_fetch=lambda url: fetcher.get(url, force_refresh=True)`.

The hands-on walk-through is `examples/04_enterprise/04_revocation_registry.py`.
Add `--offline` to run it against a stand-in on your own machine. The registry
itself is `revocation-registry-worker/` in the repository.

## Common errors

- **`revoked`** (or **`suspended`**): working as intended. The issuer set
  the bit, and the verifier saw it. If you didn't expect it, check the issuer's
  status list state and force-refresh the fetcher.
- **`status_unavailable`**: the status couldn't be established, so the
  credential is refused. `vouch verify` names the address of the list it
  tried. One of these happened:
  - the list couldn't be fetched,
  - it's unsigned, or signed by someone other than the credential's issuer,
  - it's outside its validity window,
  - it breaks the strict profile, for example a `statusPurpose` that doesn't
    match the list's, or a `statusListIndex` that isn't a plain number in a
    string, or
  - the entry is of a type the verifier can't check.
- **`revocation_unavailable`**: a DID revocation registry couldn't answer (a
  guard given `revocation_registry=`, or the vitals service). The call is
  refused.
- **Issuer re-allocates the same index after restart**: the issuer didn't save
  `nextIndex`. Use the `to_state_dict` / `from_state_dict` pattern, or use
  `FilesystemStatusListStore`.

## Bounded-staleness revocation for disconnected verifiers

Use this when a verifier can't reach the internet to get a current list.

Everything above assumes the verifier can reach a current status list. A
verifier at the disconnected edge (in space, underground, under water) can't.
It holds a snapshot synced at last contact. So a credential revoked after that
sync still looks valid. Out there, revocation is a *freshness* problem, not a
*signature* problem.

`vouch.status.list.evaluate_freshness` handles this. It weighs how old the
snapshot is against how serious the action is, and refuses when the view is too
old.

```python
from vouch.status.list import evaluate_freshness, CONSEQUENCE_CRITICAL

verdict = evaluate_freshness(tier=CONSEQUENCE_CRITICAL, snapshot=snapshot, now=now)
if verdict.allow and not revoked_bit:
    ...  # authorize
```

Each consequence tier has a default staleness budget: how old the snapshot may
be. Each deployment can override these.

- `routine` = 30 days
- `sensitive` = 24 hours
- `critical` = 1 hour

The gate refuses whenever things are unclear:

- An unknown tier is treated as `critical`.
- A snapshot past its own `validUntil`, or with a malformed `validFrom`, is
  treated as absent.
- An absent snapshot allows only `routine`.
- A *known* revocation (the bit is set) always denies, however fresh the
  snapshot is.

The full design is in `docs/dtn-bounded-staleness-revocation.md`. It includes a
matching proof-of-freshness on the presenter's side: a relay-issued
`FreshnessToken` bound to a monotonic DTN epoch. See also the
`disconnected-edge` reference and `examples/disconnected_exchange_demo.py`.

## When a shared stop list or a helper is stopped

- Make a shared list once: `vouch revoke --list /srv/vouch/vouch-revoked.json --new-list`. For every other server, run it without `--new-list`.
- A shared list that goes missing makes every call refused until you put it back.
- You can stop a helper of your server too: a heartbeat vitals service, an escrow or an authority. What it says then no longer counts, and neither does what it said before.
- If only that authority had suspended an agent or ended its grants, stop the agent yourself.
