# did:webvh Reference

did:webvh is did:web with a history you can check. Use it when you own a domain and want every key change to be provable, so a verifier can see how today's key came to be.

Think of a passport that keeps every old stamp. did:web shows only the current page. did:webvh shows every page, each one sealed to the page before.

It's version 1.0, from the Decentralized Identity Foundation. Vouch Protocol resolves it (looks it up and checks it) in Python, TypeScript, Go and the Rust core, and through the core in every binding. The Python SDK and the `vouch` command line can create new did:webvh DIDs.

Spec: https://identity.foundation/didwebvh/v1.0/. Vouch Protocol's own rules for it are in Section 6.1.3 of the specification.

## What it is

A did:webvh DID looks like a did:web DID with one extra part, the SCID:

```
did:webvh:QmXhVjFG6EBTosDastaaHMRypm2qSv4SMGctADsx878Yux:example.com
```

The SCID (self-certifying identifier) is a fingerprint of the identity's opening entry. So the name itself pins down where its history starts.

With did:web, the domain serves one JSON file, and whatever it says today is the truth.

With did:webvh, the domain serves a log called `did.jsonl`. Each line is one version: a signed entry, chained to the one before by a hash. A verifier:

1. reads every line,
2. checks every hash and signature, and
3. uses the latest line's `state` as the DID document.

Nothing is hosted beyond that one file.

Where the log lives:

- No path: `https://example.com/.well-known/did.jsonl`
- With a path: `did:webvh:<scid>:example.com:dids:issuer` is `https://example.com/dids/issuer/did.jsonl`
- With a port: `did:webvh:<scid>:example.com%3A8443` is `https://example.com:8443/.well-known/did.jsonl`

## When to use which method

- **did:key**: quick experiments and short-lived agents. The key is the identity, so a new key means a new identity.
- **did:web**: you own a domain and want the simplest setup. You change keys by editing the file, and verifiers trust the domain.
- **did:webvh**: you own a domain and want key changes to be provable. Good for long-lived agents, for issuers whose credentials are checked months later, and anywhere a verifier should see the history behind today's key.

## What Vouch Protocol checks

Vouch Protocol checks every entry in the log. A failure in any entry refuses the whole log, even when you asked for an earlier version.

When a log has several problems, the order of the checks decides which error is reported. That order is in Section 6.1.3.3 of the specification, and it's the same order as `vouch/did/webvh.py`.

In short, each entry must pass these checks:

- **Shape.** The line is one JSON object with exactly the members `versionId`, `versionTime`, `parameters`, `state`, `proof`. No repeated names, no lone surrogates, no number beyond plus or minus (2^53 - 1), and nesting at most 64 levels deep.
- **Version id.** `versionId` is `<n>-<entryHash>`, counting up from 1 by one. The entry hash must match. It's the base58btc multihash of the JCS form of the entry without its proof, with `versionId` set to the previous entry's `versionId`.
- **Time.** `versionTime` is UTC, later than the one before, and at most 300 seconds ahead of the verifier's clock.
- **Parameters.** Parameters hold only defined members, and no `null`. Entry 1 sets `method` (`did:webvh:1.0`), `scid` and `updateKeys`.
- **Proofs.** Every proof is a `DataIntegrityProof` with cryptosuite `eddsa-jcs-2022` and purpose `assertionMethod`. It's made by a `did:key:<multikey>#<multikey>` key that's listed in the `updateKeys` in force. Signatures are checked as strict Ed25519. The standard allows this one cryptosuite for log entries, so an entry carries no post-quantum signature.
- **Pre-rotation** (announcing the next keys ahead of time, as hashes). When the previous entry set `nextKeyHashes`, this entry must list `updateKeys` explicitly, every key must hash into the previous `nextKeyHashes`, and a new `nextKeyHashes` must be given. An empty list switches pre-rotation off.
- **Identity.** `state.id` is the DID exactly.

## Supported scope

What Vouch Protocol supports for did:webvh:

- `did:webvh:1.0` logs with SHA-256 multihashes and `eddsa-jcs-2022` log proofs.
- The full DID syntax: ASCII (`xn--`) domains with two or more labels, an optional port, path segments.
- Pre-rotation, key rotation and updates.
- The latest state as the DID document, with metadata: `versionId`, `versionTime`, `created`, `updated`, `scid`, `portable`, `deactivated`, `ttl`, `witness`, `watchers`.
- Resolver options that pick one version: `versionId`, `versionTime` or `versionNumber`. Credential verification always uses the latest entry.
- A record of the highest version seen per DID. So a log served later with fewer entries, or with a different history, is refused. When a verifier sees a log that ends in a deactivation, it records that version too. So the copy of the log from before the deactivation is refused afterwards. The Python verifiers keep one record for the whole program by default.
- Creating a DID: the first log entry for an Ed25519 key, in every language (Python `vouch.did.webvh.create_log`, TypeScript `createDidWebvhLog`, Go `signer.CreateDIDWebVHLog`, Rust `did_webvh::create_log`, C++ `vouch::create_did_webvh_log`, .NET `DidWebvh.CreateLog`, Java and Swift `DidWebvh.createLog`) and on the command line (`vouch init --webvh`). The same key, domain, path and time give the same DID and the same bytes in every language. The log lists `#key-1` only. A post-quantum key is added with a later log entry, which other did:webvh tools can write (https://didwebvh.info).

## Refusals (the rules)

These are refused, with the error code shown:

- A non-empty `witness` parameter: `unsupported`.
- A `state.id` that changes: `invalidDid` when the DID isn't portable, `unsupported` when it is (that's moving a DID). A first entry with `portable: true` is accepted while the DID stays where it is.
- Any method other than `did:webvh:1.0`: `unsupported` for a version-shaped value (`did:webvh:0.5`, `did:webvh:2.0`), `invalidDid` otherwise.
- A domain whose `%XX` escapes decode to non-ASCII text (an internationalized name in its U-label form): `unsupported`. Write the `xn--` form instead.
- Raw non-ASCII characters in the DID, a single-label domain, an IP address in any form, or `localhost`: `invalidDid`.
- A DID URL (a path, query or fragment after the DID): `unsupported`. Resolution returns the DID document. It doesn't dereference DID URLs or add implicit services.
- A deactivated DID, when the latest entry is selected: `deactivated`. An earlier version can still be queried, and its metadata says `deactivated: true`. The verifier records the deactivating version first, so an older copy of the log (from before the deactivation) is refused later.
- Log proofs of any other cryptosuite, and ML-DSA keys in `updateKeys`.
- A log over the limits (`tooLarge`). The defaults are:
  - 1 MiB for the log,
  - 1000 entries,
  - 128 KiB per line,
  - 4 proofs per entry,
  - 32 `updateKeys`,
  - 32 `nextKeyHashes`.

  Every limit is a whole number from 1 to 2^53 - 1. A caller may lower any limit. `max_bytes` may be raised up to 5 MiB, and `max_line_bytes` may be raised too (a line is never longer than the log). The entry, proof and key counts can't go past their defaults.

A few more rules:

- `did-witness.json` is never fetched, and watchers are never contacted.
- A did:webvh DID is never treated as the did:web DID at the same location.
- Fetching follows the same rules as did:web: HTTPS only, no redirects, public addresses only, a size cap and one deadline. The deadline also covers checking the entries.

## Using a credential from a did:webvh issuer

When a credential comes from a did:webvh issuer, the selected (latest) state is the DID document. The same rules apply as for did:web:

- The state's `id` is the DID exactly.
- The key the proof names is a verification method whose `controller` is the DID, and it's listed under `assertionMethod`. Keys in `updateKeys` sign log entries only. They're never credential keys unless the state lists them under `assertionMethod`.
- Post-quantum downgrade rule: when the selected state lists an ML-DSA-44 key under `assertionMethod`, the post-quantum proof is required on the credential and is checked with that key. So it can't be dropped.
- The issuer DID and the proof's `verificationMethod` carry no query and no path.

Where it works:

- **Python:** `vouch.verify`, `Verifier` (and `Verifier.averify`), `vouch.resolve_did`, delegation chain issuers, status list and revocation checks, and the Hasura webhook.
- **TypeScript:** `verify`, `Verifier`, status lists and trusted roots.
- **Go:** `VerifyWith`, delegation chains and trusted roots.
- **Robotics:** the robotics handshake reads the did:webvh domain for its domain trust policy. It doesn't fetch the log.

### On the command line

`vouch verify cred.json` checks a did:webvh credential too.

- On the machine that made the identity with `vouch init --webvh`, it uses the hosted log when it can fetch one, and the log saved beside the identity when nothing is hosted yet. It says which one it used.
- `vouch verify cred.json --did-log did.jsonl` checks against a log file that isn't hosted yet. Repeat the option for more than one log.
- When no log can be read, the refusal names the URL the log must be hosted at, and the ways to fix it.
- When a log file doesn't verify, it says why.

### In Python

`vouch.verify`, `Verifier` and `verify_delegation_chain` take two options for did:webvh:

- `did_webvh_record=`: the record of the highest version seen.
  - By default it's the process-wide `vouch.did.webvh.DEFAULT_RECORD`.
  - Pass your own (anything with `get` and `put`, for example a store shared by several servers), or `False` for none.
  - Trusted roots are pinned in it, so they're never forgotten.
  - A record you write yourself and share between servers must keep the higher version when `put` is called (compare, then set), as `MemoryVersionRecord` does. The library also reads the record again just before it puts, and never moves it back.
- `did_log_fetcher=`: a function `url -> bytes` that hands over the log instead of fetching it over HTTPS, for example a local copy or your own cache. The log is checked in full either way.

Caching works like this:

- A state fetched over HTTPS is reused for up to five minutes, or less when the log's `ttl` asks (`ttl` 0: never).
- It's reused only while the record has seen nothing newer.
- A log that comes from your own `did_log_fetcher` is checked in full every time.
- `Verifier.averify` resolves did:webvh the same way as `Verifier.verify`.

## Issue as a did:webvh DID

From the command line, two steps make the identity and write its log:

```bash
vouch init --webvh example.com
vouch did-log --out did.jsonl
```

1. `vouch init --webvh` makes a new Ed25519 key and a did:webvh DID for it. It saves both, like `vouch init` does, and prints the address to serve the log from (`https://example.com/.well-known/did.jsonl`).
2. `vouch did-log` writes the log. `--did` picks one identity when several are saved. Without `--out`, it prints the log.
3. Upload `did.jsonl` to that address.
4. `vouch sign` now signs as the new DID. Add `--did` when you keep more than one identity.

The log lists `#key-1` only. It has no post-quantum key, because adding one takes a later log entry, which other did:webvh tools can write (https://didwebvh.info).

A port or a path goes after the domain. Inside the DID, the port is written `%3A`, and a path becomes extra `:` parts:

| Command | DID (the part after `did:webvh:` is the SCID, different for every key) | Log address |
| --- | --- | --- |
| `vouch init --webvh example.com:8443/agents` | `did:webvh:QmYinDC2yVSPhH5TJgEJBmn4eH1tMaMHjBZGvifxUV3Xjr:example.com%3A8443:agents` | `https://example.com:8443/agents/did.jsonl` |
| `vouch init --webvh example.com/agents/billing` | `did:webvh:QmbYhi9bksfi2ynH7B4jSnT8YC9mj1RnHNcPPAwTMY4qDV:example.com:agents:billing` | `https://example.com/agents/billing/did.jsonl` |

Running `vouch init --webvh` again for the same log address keeps the existing identity and prints the log address. That holds however the domain is spelled (`example.com`, `EXAMPLE.com`, `example.com:443`, `example.com/`).

Write `--webvh` as plain text: `%XX` escapes are refused. An internationalized domain gets a hint to write it in its A-label (`xn--`) form, for example `xn--mnchen-3ya.de`.

### Test before you host

You can check credentials before the log is online. The log is fetched over HTTPS only, and `localhost` isn't a did:webvh location. So a local web server can't stand in for the real address. Hand the verifier the log file instead.

On the command line, `--did-log` reads a log file that is not hosted yet:

```bash
vouch sign hello > cred.json
vouch verify cred.json --did-log did.jsonl
```

In Python, `did_log_fetcher=` is a function that takes the URL and returns the log bytes. This example makes an identity, saves its log to a file, and verifies a credential against that file:

```python
import vouch
from vouch import Signer
from vouch.did import webvh as did_webvh

keys = vouch.generate_identity()
did, log = did_webvh.create_log(keys, "example.com")
keys.did = did
with open("did.jsonl", "wb") as f:       # the file you would host
    f.write(log)

signer = Signer.from_keypair(keys)
intent = {"action": "read", "target": "ledger", "resource": "https://bank.example.com/ledger"}

def read_local_log(url):
    print("asked for", url)
    with open("did.jsonl", "rb") as f:
        return f.read()

credential = signer.sign(intent=intent)
ok, passport = vouch.verify(credential, did_log_fetcher=read_local_log)
print(ok, passport.issuer == did)

# A credential can be used once, so a second check of the same one is refused.
ok, passport = vouch.verify(credential, did_log_fetcher=read_local_log)
print(ok)

# For repeated checks while testing, turn replay protection off.
for _ in range(2):
    ok, passport = vouch.verify(credential, did_log_fetcher=read_local_log, replay_store=False)
    print(ok)
```

It prints this:

```
asked for https://example.com/.well-known/did.jsonl
True True
asked for https://example.com/.well-known/did.jsonl
False
asked for https://example.com/.well-known/did.jsonl
True
asked for https://example.com/.well-known/did.jsonl
True
```

`create_log(key, domain, path=None, now=None)` takes an Ed25519 private key, a `Signer`, a key pair or a private JWK. It returns `(did, log_bytes)`.

The log has one entry:

- `updateKeys` is the key (it signs the next entry).
- `portable` is false.
- The DID document lists the same key as `#key-1` under `assertionMethod`.

To add entries later (a new key, pre-rotation, deactivation), use the DIF did:webvh tools listed at https://didwebvh.info, and sign with the key in `updateKeys`.

## Trusted roots

A trusted root is an identity you've chosen to accept. For did:webvh, a trusted root is the exact DID, SCID included:

```bash
vouch trust did:webvh:QmXhVjFG6EBTosDastaaHMRypm2qSv4SMGctADsx878Yux:example.com
```

Where the root goes:

- **Command line and services:** `vouch trust` writes the root into `trust.roots` of the policy in use: the file `VOUCH_POLICY` names, then `./vouch-policy.json`, then your own `~/.vouch/policy.json`. It prints the file it changed.
- **A library call:** passes it as `trusted_root=[...]`.

`vouch.resolve_did(did)` returns the DID document of a did:key (offline), did:web or did:webvh DID.

A bare domain always means its did:web, never a did:webvh DID. `vouch trust example.com` saves `did:web:example.com`, and says that a did:webvh issuer is trusted by its exact DID. A root with a query, path or fragment is refused.

## Error codes

Every refusal has a stable code and a fixed text. When one entry is at fault, it also gives the log line, counting from 1.

| Code | Meaning |
| --- | --- |
| `invalidDid` | The DID or its log is not valid. |
| `notFound` | No log, or no version matches the query. |
| `unsupported` | Outside the supported scope above. |
| `deactivated` | The selected version is the deactivated one. |
| `tooLarge` | A size or count limit was exceeded. |
| `timeout` | Resolution took longer than the deadline. |
| `fetchFailed` | The log could not be fetched. |

When a log has several problems, the first check that fails decides the error. Every language checks in the same order. Shared test vectors: `test-vectors/did-webvh/vector.json`.

## Python

```python
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from vouch.did import webvh as did_webvh

# Make a one-entry log to work with (a fixed key and time, so the output is the same every run).
key = Ed25519PrivateKey.from_private_bytes((1).to_bytes(32, "big"))
did, log = did_webvh.create_log(key, "example.com", now=datetime(2026, 11, 30, tzinfo=timezone.utc))
print(did)

# Offline: you hand over the bytes, nothing is fetched.
result = did_webvh.verify_did_webvh_log(did, log)
print(result.document.id == did)
print(result.metadata["versionId"])
print(result.document.raw["assertionMethod"])

# A log that does not belong to this DID is refused with a stable code.
try:
    did_webvh.verify_did_webvh_log(did, log.replace(b"example.com", b"example.org"))
except did_webvh.DIDWebVHError as err:
    print(err.code, "-", err.text)

RECORD = did_webvh.MemoryVersionRecord()  # make it once, keep it for good
result = did_webvh.resolve_did_webvh_sync(did, record=RECORD, fetch=lambda url: log)
print(RECORD.get(did))
```

The snippet makes its own log, so it runs anywhere `vouch-protocol` is installed. The key and the time are fixed, so it prints the same lines every run:

```
did:webvh:QmNU5r3GMZvrtMR1MPGfKppWawc4FioihhShG747UxEYSY:example.com
True
1-QmSuf1zPUyNToDs1TVDuaFJoYhZqp6LUZYMJbVCRXihcVK
['did:webvh:QmNU5r3GMZvrtMR1MPGfKppWawc4FioihhShG747UxEYSY:example.com#key-1']
invalidDid - the SCID is not the hash of the first entry
1-QmSuf1zPUyNToDs1TVDuaFJoYhZqp6LUZYMJbVCRXihcVK
```

`did_webvh.resolve_did_webvh_sync(did, record=RECORD)` (or the async `resolve_did_webvh`) fetches the log over HTTPS. It checks the log against the record of the highest version seen. Make the record once and pass the same one every time, as the last lines of the snippet above do.

- `fetch=` hands over the log: a plain function, or an `async` one for `resolve_did_webvh`. Leave it out to fetch over HTTPS.
- `WebvhLimits` sets the limits.
- Other names: `parse_did_webvh`, `did_webvh_to_url`, `is_did_webvh`, `create_log`, `DEFAULT_RECORD`.

## TypeScript

The TypeScript and Go snippets read `test-vectors/did-webvh/example.jsonl`. That file is in a source checkout of the repository (`git clone https://github.com/vouch-protocol/vouch`). It isn't in the npm or Go packages. To use a log of your own, write it with `vouch did-log --out did.jsonl` and use that DID.

```typescript
import { readFileSync } from 'node:fs';
import { resolveDidWebvh, verifyDidWebvhLog, DidWebvhError, MemoryVersionRecord } from '@vouch-protocol-official/sdk';

const did = 'did:webvh:QmcVV8gJhTXGJBjbTmpfeuUS1GrHyUr8ntX7u4kePMGiFy:example.com';
const log = readFileSync('test-vectors/did-webvh/example.jsonl');

// A stub fetcher hands back local bytes. Leave it out and the SDK fetches over HTTPS.
const record = new MemoryVersionRecord();
const result = await resolveDidWebvh(did, { fetch: async () => log, record });
console.log(result.document.id === did, result.metadata.versionId);

try {
  verifyDidWebvhLog(did, new TextEncoder().encode(log.toString().replace('example.com', 'example.org')));
} catch (err) {
  if (err instanceof DidWebvhError) console.log(err.code, '-', err.message);
}
```

`verify(credential, { fetchDidLog: async (url) => bytes })` controls where the log comes from.

Other names: `parseDidWebvh`, `didWebvhToUrl`, `isDidWebvh`, `resolveDidWebvhDocument`, `webvhLimits`.

## Go

The Go verifier fetches nothing unless you pass a fetcher.

```go
package main

import (
	"fmt"
	"os"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func main() {
	did := "did:webvh:QmcVV8gJhTXGJBjbTmpfeuUS1GrHyUr8ntX7u4kePMGiFy:example.com"
	log, err := os.ReadFile("test-vectors/did-webvh/example.jsonl")
	if err != nil {
		panic(err)
	}

	// The fetcher decides how the log is fetched. This one returns local bytes.
	fetch := func(url string) ([]byte, error) {
		fmt.Println("fetching", url)
		return log, nil
	}

	record, _ := signer.NewMemoryVersionRecord(1000)
	res, err := signer.ResolveDIDWebVH(did, fetch, record, time.Now(), signer.DIDWebVHOptions{})
	if err != nil {
		panic(err)
	}
	fmt.Println(res.Document["id"] == did, res.Metadata.VersionID)

	// Credentials from did:webvh issuers verify with the same fetcher.
	// ok, passport, err := signer.VerifyWith(credential, signer.WithDIDLogFetcher(fetch))
}
```

- `signer.VerifyDIDWebVHLog(did, log, time.Now(), signer.DIDWebVHOptions{})` checks bytes you hold.
- A refusal is a `*signer.DIDWebVHError` with `Code`, `Text` and `Entry`.
- `WithDIDWebVHVersionRecord` gives `VerifyWith` the highest-version-seen record.
- Other names: `ParseDIDWebVH`, `DIDWebVHLogURL`, `IsDIDWebVH`.

## Rust core and the bindings

The Rust core (`vouch_core::did_webvh`) never fetches anything. You fetch `did.jsonl` and hand it the bytes. Every binding takes JSON in and gives JSON out.

| Surface | Names |
| --- | --- |
| C ABI | `vouch_parse_did_webvh`, `vouch_verify_did_webvh_log`, `vouch_verify_with_did_webvh_log` |
| WASM (browser, Node) | `parseDidWebvh`, `verifyDidWebvhLog`, `verifyWithDidWebvhLog` |
| .NET | `Vouch.ParseDidWebvh`, `Vouch.VerifyDidWebvhLog`, `Vouch.VerifyWithDidWebvhLog` |
| JVM | `Vouch.parseDidWebvh`, `Vouch.verifyDidWebvhLog`, `Vouch.verifyWithDidWebvhLog` |
| Swift | `Vouch.parseDidWebvh`, `Vouch.verifyDidWebvhLog`, `Vouch.verifyWithDidWebvhLog` |
| C++ | `vouch::parse_did_webvh`, `vouch::verify_did_webvh_log`, `vouch::verify_with_did_webvh_log` |

- `parse` takes the DID and returns `{"scid", "host", "port", "path", "url"}` (the URL to fetch), or `{"error": {"code", "text"}}`.
- `verifyDidWebvhLog` takes `{"did", "log" or "logB64", "now", "options"}`. The options are at most one of `versionId`, `versionTime`, `versionNumber`, plus `seenVersionId` and `limits`. It returns `{"document", "metadata", "versionNumber", "latestVersionId"}`, or `{"error": {"code", "text", "entry"}}`.
- `verifyWithDidWebvhLog` takes `{"credential", "issuerLog" or "issuerLogB64", "now", "clockSkewSeconds", "trustedRoot", "requirePostQuantum", "seenVersionId", "limits", "grantKeys"}`. It returns `{"proofValid", "timeValid", "chainValid", "valid", "chainReason", "issuerVersionId", "issuerLogError"}`. Remember `issuerVersionId` as the version seen for that DID.

## Notes for answering

- did:webvh is optional. did:key and did:web stay fully supported.
- Never say a did:webvh DID is the same as the did:web DID at the same domain. They are different identifiers.
- Vouch Protocol resolves `did:webvh:1.0` logs without witnesses, for DIDs that stay at one location. For anything else, say what's supported and point to the DIF did:webvh tools at https://didwebvh.info.
- To create a did:webvh DID, point to `vouch init --webvh` or `did_webvh.create_log`. To test before the log is hosted, point to `vouch verify cred.json --did-log did.jsonl` or `did_log_fetcher=`. For updates and key rotation, point to the DIF did:webvh tools.
- Where to read more: Section 6.1.3 of the specification in `docs/specs/w3c-cg-report.md`, and `test-vectors/did-webvh/README.md`.
