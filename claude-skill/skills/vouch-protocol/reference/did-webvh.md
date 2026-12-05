# did:webvh Reference

did:webvh (version 1.0, from the Decentralized Identity Foundation) is did:web with a verifiable history. Vouch Protocol resolves it in Python, TypeScript, Go and the Rust core (and through the core in every binding), and the Python SDK and the `vouch` command line create new did:webvh DIDs.

Spec: https://identity.foundation/didwebvh/v1.0/. Vouch Protocol's own rules for it are in Section 6.1.3 of the specification.

## What it is

A did:webvh DID looks like a did:web DID with one extra part, the SCID:

```
did:webvh:QmXhVjFG6EBTosDastaaHMRypm2qSv4SMGctADsx878Yux:example.com
```

The SCID is a fingerprint of the identity's opening entry, so the name itself commits to where its history starts.

With did:web, the domain serves one JSON file and whatever it says today is the truth. With did:webvh, the domain serves a log called `did.jsonl`. Each line is one version: a signed entry chained to the one before by a hash. A verifier reads every line, checks every hash and signature, and uses the latest line's `state` as the DID document. Nothing is hosted beyond that one file.

Log location:

- No path: `https://example.com/.well-known/did.jsonl`
- With a path: `did:webvh:<scid>:example.com:dids:issuer` is `https://example.com/dids/issuer/did.jsonl`
- With a port: `did:webvh:<scid>:example.com%3A8443` is `https://example.com:8443/.well-known/did.jsonl`

## When to use which method

- **did:key**: quick experiments and short-lived agents. The key is the identity, so a new key means a new identity.
- **did:web**: you own a domain and want the simplest setup. Change keys by editing the file; verifiers trust the domain.
- **did:webvh**: you own a domain and want key changes to be provable. Long-lived agents, issuers whose credentials are checked months later, anywhere a verifier should see the history behind today's key.

## What Vouch Protocol checks

For every entry, and a failure in any entry refuses the whole log (even when you asked for an earlier version). When a log has several problems, the order of the checks in Section 6.1.3.3 of the specification (the same order as `vouch/did/webvh.py`) decides which error is reported. In short:

- The line is one JSON object with exactly the members `versionId`, `versionTime`, `parameters`, `state`, `proof`, no repeated names, no lone surrogates, no number beyond plus or minus (2^53 - 1), nesting at most 64 levels.
- `versionId` is `<n>-<entryHash>`, counting up from 1 by one, and the entry hash matches (base58btc multihash of the JCS form of the entry without its proof, with `versionId` set to the previous entry's `versionId`).
- `versionTime` is UTC, later than the one before, and at most 300 seconds ahead of the verifier's clock.
- Parameters hold only defined members, no `null`. Entry 1 sets `method` (`did:webvh:1.0`), `scid` and `updateKeys`.
- Every proof is a `DataIntegrityProof` with cryptosuite `eddsa-jcs-2022`, purpose `assertionMethod`, made by a `did:key:<multikey>#<multikey>` key that is listed in the `updateKeys` in force. Signatures are checked as strict Ed25519.
- Pre-rotation: when the previous entry set `nextKeyHashes`, this entry lists `updateKeys` explicitly, every key hashes into the previous `nextKeyHashes`, and a new `nextKeyHashes` is given (an empty list switches pre-rotation off).
- `state.id` is the DID exactly.

## Supported scope

- `did:webvh:1.0` logs with SHA-256 multihashes and `eddsa-jcs-2022` log proofs.
- The full DID syntax: ASCII (`xn--`) domains with two or more labels, an optional port, path segments.
- Pre-rotation, key rotation and updates.
- The latest state as the DID document, with metadata: `versionId`, `versionTime`, `created`, `updated`, `scid`, `portable`, `deactivated`, `ttl`, `witness`, `watchers`.
- Resolver options that pick one version: `versionId`, `versionTime` or `versionNumber`. Credential verification always uses the latest entry.
- A record of the highest version seen per DID, so a log served later with fewer entries, or a different history, is refused. When a verifier sees a log that ends in a deactivation, it records that version too, so the copy of the log from before the deactivation is refused afterwards. The Python verifiers keep one for the whole program by default.
- Creating a DID: the first log entry for an Ed25519 key, in Python (`vouch.did.webvh.create_log`) and on the command line (`vouch init --webvh`). The log lists `#key-1` only. A post-quantum key is added with a later log entry, which other did:webvh tools can write (https://didwebvh.info).

## Refusals (the rules)

- A non-empty `witness` parameter: `unsupported`.
- A `state.id` that changes: `invalidDid` when the DID is not portable, `unsupported` when it is (moving a DID). A first entry with `portable: true` is accepted while the DID stays where it is.
- Any method other than `did:webvh:1.0`: `unsupported` for a version-shaped value (`did:webvh:0.5`, `did:webvh:2.0`), `invalidDid` otherwise.
- A domain whose `%XX` escapes decode to non-ASCII text (an internationalized name in its U-label form): `unsupported` (write the `xn--` form). Raw non-ASCII characters in the DID, a single-label domain, an IP address in any form or `localhost`: `invalidDid`.
- A DID URL (a path, query or fragment after the DID): `unsupported`. Resolution returns the DID document; it does not dereference DID URLs or add implicit services.
- A deactivated DID, when the latest entry is selected: `deactivated`. An earlier version can be queried and its metadata says `deactivated: true`. The verifier records the deactivating version first, so an older copy of the log (from before the deactivation) is refused later.
- Log proofs of any other cryptosuite, and ML-DSA keys in `updateKeys`.
- A log over the limits (`tooLarge`): 1 MiB by default, 1000 entries, 128 KiB per line, 4 proofs per entry, 32 `updateKeys`, 32 `nextKeyHashes`. Every limit is a whole number from 1 to 2^53 - 1. A caller may lower any limit. `max_bytes` may be raised up to 5 MiB, and `max_line_bytes` may be raised too (a line is never longer than the log). The entry, proof and key counts cannot go past their defaults.

`did-witness.json` is never fetched and watchers are never contacted. A did:webvh DID is never treated as the did:web DID at the same location. Fetching follows the same rules as did:web: HTTPS only, no redirects, public addresses only, a size cap and one deadline, which also covers checking the entries.

## Using a credential from a did:webvh issuer

The selected (latest) state is the DID document, under the same rules as did:web:

- The state's `id` is the DID exactly.
- The key the proof names is a verification method whose `controller` is the DID and which is listed under `assertionMethod`. Keys in `updateKeys` sign log entries only; they are never credential keys unless the state lists them under `assertionMethod`.
- Post-quantum downgrade rule: when the selected state lists an ML-DSA-44 key under `assertionMethod`, the post-quantum proof is required on the credential and is checked with that key, so it cannot be dropped.
- The issuer DID and the proof's `verificationMethod` carry no query and no path.

Where it works: `vouch.verify`, `Verifier` (and `Verifier.averify`), `vouch.resolve_did`, delegation chain issuers, status list and revocation checks and the Hasura webhook in Python; `verify`, `Verifier`, status lists and trusted roots in TypeScript; `VerifyWith`, delegation chains and trusted roots in Go. The robotics handshake reads the did:webvh domain for its domain trust policy. It does not fetch the log.

On the command line, `vouch verify cred.json` checks a did:webvh credential too. On the machine that made the identity with `vouch init --webvh`, it uses the hosted log when it can fetch one, and the log saved beside the identity when nothing is hosted yet. It says which one it used. `vouch verify cred.json --did-log did.jsonl` checks against a log file that is not hosted yet (repeat the option for more than one log). When no log can be read, the refusal names the URL the log must be hosted at and the ways to fix it. When a log file does not verify, it says why.

In Python, `vouch.verify`, `Verifier` and `verify_delegation_chain` take two options for did:webvh:

- `did_webvh_record=`: the record of the highest version seen. By default the process-wide `vouch.did.webvh.DEFAULT_RECORD`; pass your own (anything with `get` and `put`, for example a store shared by several servers) or `False` for none. Trusted roots are pinned in it, so they are never forgotten. A record you write yourself and share between servers must keep the higher version when `put` is called (compare, then set), as `MemoryVersionRecord` does. The library also reads the record again just before it puts, and never moves it back.
- `did_log_fetcher=`: a function `url -> bytes` that hands over the log instead of fetching it over HTTPS (a local copy, your own cache). The log is checked in full either way.

A state fetched over HTTPS is reused for up to five minutes, or less when the log's `ttl` asks (`ttl` 0: never). It is reused only while the record has seen nothing newer. A log that comes from your own `did_log_fetcher` is checked in full every time. `Verifier.averify` resolves did:webvh the same way as `Verifier.verify`.

## Issue as a did:webvh DID

From the command line:

```bash
vouch init --webvh example.com
vouch did-log --out did.jsonl
```

`vouch init --webvh` makes a new Ed25519 key and a did:webvh DID for it, saves both like `vouch init` does, and prints the address to serve the log from (`https://example.com/.well-known/did.jsonl`). `vouch did-log` writes the log (`--did` picks one identity when several are saved; without `--out` it prints the log). Upload `did.jsonl` to that address; `vouch sign` then signs as the new DID (add `--did` when you keep more than one identity).

The log lists `#key-1` only. It has no post-quantum key, because adding one takes a later log entry, which other did:webvh tools can write (https://didwebvh.info).

A port or a path goes after the domain. The port is written `%3A` inside the DID, and a path becomes extra `:` parts:

| Command | DID (the part after `did:webvh:` is the SCID, different for every key) | Log address |
| --- | --- | --- |
| `vouch init --webvh example.com:8443/agents` | `did:webvh:QmYinDC2yVSPhH5TJgEJBmn4eH1tMaMHjBZGvifxUV3Xjr:example.com%3A8443:agents` | `https://example.com:8443/agents/did.jsonl` |
| `vouch init --webvh example.com/agents/billing` | `did:webvh:QmbYhi9bksfi2ynH7B4jSnT8YC9mj1RnHNcPPAwTMY4qDV:example.com:agents:billing` | `https://example.com/agents/billing/did.jsonl` |

Running `vouch init --webvh` again for the same log address keeps the existing identity and prints the log address, however the domain is spelled (`example.com`, `EXAMPLE.com`, `example.com:443`, `example.com/`). Write `--webvh` as plain text: `%XX` escapes are refused. An internationalized domain gets a hint to write it in its A-label (`xn--`) form, for example `xn--mnchen-3ya.de`.

### Test before you host

The log is fetched over HTTPS only, and `localhost` is not a did:webvh location, so a local web server cannot stand in for the real address. Hand the verifier the log file instead.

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
print(ok, passport.iss == did)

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

`create_log(key, domain, path=None, now=None)` takes an Ed25519 private key, a `Signer`, a key pair or a private JWK, and returns `(did, log_bytes)`. The log has one entry: `updateKeys` is the key (it signs the next entry), `portable` is false, and the DID document lists the same key as `#key-1` under `assertionMethod`. To add entries later (a new key, pre-rotation, deactivation), use the DIF did:webvh tools listed at https://didwebvh.info and sign with the key in `updateKeys`.

## Trusted roots

A did:webvh trusted root is the exact DID, SCID included:

```bash
vouch trust did:webvh:QmXhVjFG6EBTosDastaaHMRypm2qSv4SMGctADsx878Yux:example.com
```

`vouch trust` writes the root into `trust.roots` of `~/.vouch/policy.json`, which the command-line tools read. A service lists the same DID under `trust.roots` in its `vouch-policy.json`, and a library call passes it as `trusted_roots=[...]`. `vouch.resolve_did(did)` returns the DID document of a did:key (offline), did:web or did:webvh DID.

A bare domain always means its did:web, never a did:webvh DID: `vouch trust example.com` saves `did:web:example.com` and says that a did:webvh issuer is trusted by its exact DID. A root with a query, path or fragment is refused.

## Error codes

Every refusal has a stable code, a fixed text, and (when one entry is at fault) the 1-based log line.

| Code | Meaning |
| --- | --- |
| `invalidDid` | The DID or its log is not valid. |
| `notFound` | No log, or no version matches the query. |
| `unsupported` | Outside the supported scope above. |
| `deactivated` | The selected version is the deactivated one. |
| `tooLarge` | A size or count limit was exceeded. |
| `timeout` | Resolution took longer than the deadline. |
| `fetchFailed` | The log could not be fetched. |

When a log has several problems, the first check that fails decides the error, and every language checks in the same order. Shared vectors: `test-vectors/did-webvh/vector.json`.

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

The snippet makes its own log, so it runs anywhere `vouch-protocol` is installed. Because the key and the time are fixed, it prints the same lines every run:

```
did:webvh:QmNU5r3GMZvrtMR1MPGfKppWawc4FioihhShG747UxEYSY:example.com
True
1-QmSuf1zPUyNToDs1TVDuaFJoYhZqp6LUZYMJbVCRXihcVK
['did:webvh:QmNU5r3GMZvrtMR1MPGfKppWawc4FioihhShG747UxEYSY:example.com#key-1']
invalidDid - the SCID is not the hash of the first entry
1-QmSuf1zPUyNToDs1TVDuaFJoYhZqp6LUZYMJbVCRXihcVK
```

`did_webvh.resolve_did_webvh_sync(did, record=RECORD)` (or the async `resolve_did_webvh`) fetches the log over HTTPS and checks it against the record of the highest version seen. Make the record once and pass the same one every time (the last lines of the snippet above do this).

`fetch=` hands over the log (a plain function, or an `async` one for `resolve_did_webvh`); leave it out to fetch over HTTPS. `WebvhLimits` sets the limits. Other names: `parse_did_webvh`, `did_webvh_to_url`, `is_did_webvh`, `create_log`, `DEFAULT_RECORD`.

## TypeScript

The TypeScript and Go snippets read `test-vectors/did-webvh/example.jsonl`, which is in a source checkout of the repository (`git clone https://github.com/vouch-protocol/vouch`), not in the npm or Go packages. To use a log of your own, write it with `vouch did-log --out did.jsonl` and use that DID.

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

`verify(credential, { fetchDidLog: async (url) => bytes })` controls where the log comes from. Other names: `parseDidWebvh`, `didWebvhToUrl`, `isDidWebvh`, `resolveDidWebvhDocument`, `webvhLimits`.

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

`signer.VerifyDIDWebVHLog(did, log, time.Now(), signer.DIDWebVHOptions{})` checks bytes you hold. A refusal is a `*signer.DIDWebVHError` with `Code`, `Text` and `Entry`. `WithDIDWebVHVersionRecord` gives `VerifyWith` the highest-version-seen record. Other names: `ParseDIDWebVH`, `DIDWebVHLogURL`, `IsDIDWebVH`.

## Rust core and the bindings

The Rust core (`vouch_core::did_webvh`) never fetches: you fetch `did.jsonl` and hand it the bytes. Every binding takes JSON in and gives JSON out.

| Surface | Names |
| --- | --- |
| C ABI | `vouch_parse_did_webvh`, `vouch_verify_did_webvh_log`, `vouch_verify_with_did_webvh_log` |
| WASM (browser, Node) | `parseDidWebvh`, `verifyDidWebvhLog`, `verifyWithDidWebvhLog` |
| .NET | `Vouch.ParseDidWebvh`, `Vouch.VerifyDidWebvhLog`, `Vouch.VerifyWithDidWebvhLog` |
| JVM | `Vouch.parseDidWebvh`, `Vouch.verifyDidWebvhLog`, `Vouch.verifyWithDidWebvhLog` |
| Swift | `Vouch.parseDidWebvh`, `Vouch.verifyDidWebvhLog`, `Vouch.verifyWithDidWebvhLog` |
| C++ | `vouch::parse_did_webvh`, `vouch::verify_did_webvh_log`, `vouch::verify_with_did_webvh_log` |

- `parse` takes the DID and returns `{"scid", "host", "port", "path", "url"}` (the URL to fetch), or `{"error": {"code", "text"}}`.
- `verifyDidWebvhLog` takes `{"did", "log" or "logB64", "now", "options"}` (options: at most one of `versionId`, `versionTime`, `versionNumber`, plus `seenVersionId` and `limits`) and returns `{"document", "metadata", "versionNumber", "latestVersionId"}`, or `{"error": {"code", "text", "entry"}}`.
- `verifyWithDidWebvhLog` takes `{"credential", "issuerLog" or "issuerLogB64", "now", "clockSkewSeconds", "trustedRoots", "requirePostQuantum", "seenVersionId", "limits", "grantKeys"}` and returns `{"proofValid", "timeValid", "chainValid", "valid", "chainReason", "issuerVersionId", "issuerLogError"}`. Remember `issuerVersionId` as the version seen for that DID.

## Notes for answering

- did:webvh is optional. did:key and did:web stay fully supported.
- Never say a did:webvh DID is the same as the did:web DID at the same domain. They are different identifiers.
- Vouch Protocol resolves `did:webvh:1.0` logs without witnesses, for DIDs that stay at one location. For anything else, say what is supported and point to the DIF did:webvh tools at https://didwebvh.info.
- To create a did:webvh DID, point to `vouch init --webvh` or `did_webvh.create_log`. To test before the log is hosted, point to `vouch verify cred.json --did-log did.jsonl` or `did_log_fetcher=`. For updates and key rotation, point to the DIF did:webvh tools.
- Where to read more: Section 6.1.3 of the specification in `docs/specs/w3c-cg-report.md`, and `test-vectors/did-webvh/README.md`.
