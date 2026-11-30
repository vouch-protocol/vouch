# did:webvh Reference

did:webvh (version 1.0, from the Decentralized Identity Foundation) is did:web with a verifiable history. Vouch Protocol resolves it in Python, TypeScript, Go and the Rust core (and through the core in every binding), and the Python SDK and the `vouch` command line create new did:webvh DIDs.

Spec: https://identity.foundation/didwebvh/v1.0/. Vouch Protocol's own rules for it are in Section 6.1.3 of the v1.7 draft report.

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

For every entry, and a failure in any entry refuses the whole log (even when you asked for an earlier version). When a log has several problems, the order of the checks in Section 6.1.3.3 of the v1.7 draft (the same order as `vouch/did_webvh.py`) decides which error is reported. In short:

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
- A record of the highest version seen per DID, so a log served later with fewer entries, or a different history, is refused. The Python verifiers keep one for the whole program by default.
- Creating a DID: the first log entry for an Ed25519 key, in Python (`did_webvh.create_log`) and on the command line (`vouch init --webvh`). Later entries are made with the DIF did:webvh tools listed at https://didwebvh.info.

## Refusals (the rules)

- A non-empty `witness` parameter: `unsupported`.
- A `state.id` that changes: `invalidDid` when the DID is not portable, `unsupported` when it is (moving a DID). A first entry with `portable: true` is accepted while the DID stays where it is.
- Any method other than `did:webvh:1.0`: `unsupported` for a version-shaped value (`did:webvh:0.5`, `did:webvh:2.0`), `invalidDid` otherwise.
- A domain whose `%XX` escapes decode to non-ASCII text (an internationalized name in its U-label form): `unsupported` (write the `xn--` form). Raw non-ASCII characters in the DID, a single-label domain, an IP address in any form or `localhost`: `invalidDid`.
- A DID URL (a path, query or fragment after the DID): `unsupported`. Resolution returns the DID document; it does not dereference DID URLs or add implicit services.
- A deactivated DID, when the latest entry is selected: `deactivated`. An earlier version can be queried and its metadata says `deactivated: true`.
- Log proofs of any other cryptosuite, and ML-DSA keys in `updateKeys`.
- A log over the limits (`tooLarge`): 1 MiB by default and never more than 5 MiB, 1000 entries, 128 KiB per line, 4 proofs per entry, 32 `updateKeys`, 32 `nextKeyHashes`. A caller may lower any limit; the entry, proof and key counts cannot be raised.

`did-witness.json` is never fetched and watchers are never contacted. A did:webvh DID is never treated as the did:web DID at the same location. Fetching follows the same rules as did:web: HTTPS only, no redirects, public addresses only, a size cap and one deadline, which also covers checking the entries.

## Using a credential from a did:webvh issuer

The selected (latest) state is the DID document, under the same rules as did:web:

- The state's `id` is the DID exactly.
- The key the proof names is a verification method whose `controller` is the DID and which is listed under `assertionMethod`. Keys in `updateKeys` sign log entries only; they are never credential keys unless the state lists them under `assertionMethod`.
- Post-quantum downgrade rule: when the selected state lists an ML-DSA-44 key under `assertionMethod`, the post-quantum proof is required on the credential and is checked with that key, so it cannot be dropped.
- The issuer DID and the proof's `verificationMethod` carry no query and no path.

Where it works: `vouch.verify`, `Verifier`, `AsyncVerifier`, delegation chain issuers, status list and revocation checks, the Hasura webhook and the robotics handshake in Python; `verify`, `Verifier`, status lists, trusted roots and the robotics handshake in TypeScript; `VerifyWith`, delegation chains, trusted roots and the robotics handshake in Go.

In Python, `vouch.verify`, `Verifier`, `AsyncVerifier` and `verify_delegation_chain` take two options for did:webvh:

- `did_webvh_record=`: the record of the highest version seen. By default the process-wide `did_webvh.DEFAULT_RECORD`; pass your own (anything with `get` and `put`, for example a store shared by several servers) or `False` for none. Trusted roots are pinned in it, so they are never forgotten.
- `did_log_fetcher=`: a function `url -> bytes` that hands over the log instead of fetching it over HTTPS (a local copy, your own cache). The log is checked in full either way.

A state fetched over HTTPS is reused for up to five minutes, or less when the log's `ttl` asks (`ttl` 0: never).

## Issue as a did:webvh DID

From the command line:

```bash
vouch init --webvh example.com
vouch did-log --out did.jsonl
```

`vouch init --webvh` makes a new key and a did:webvh DID for it, saves both like `vouch init` does, and prints the address to serve the log from (`https://example.com/.well-known/did.jsonl`). `vouch did-log` writes the log (`--did` picks one identity when several are saved; without `--out` it prints the log). Upload `did.jsonl` to that address; `vouch sign` then signs as the new DID (add `--did` when you keep more than one identity). `--webvh example.com:8443` adds a port, and `--webvh example.com/agents/billing` serves the log from `https://example.com/agents/billing/did.jsonl`. Running it again for the same place keeps the identity already there.

In Python:

```python
import vouch
from vouch import Signer, did_webvh

keys = vouch.generate_identity()
did, log = did_webvh.create_log(keys, "example.com")
keys.did = did
print(did)                               # did:webvh:Qm...:example.com
print(did_webvh.did_webvh_to_url(did))   # https://example.com/.well-known/did.jsonl

signer = Signer.from_keypair(keys)
credential = signer.sign(
    intent={"action": "read", "target": "ledger", "resource": "https://bank.example.com/ledger"}
)

# Until did.jsonl is online, hand the log to the verifier yourself.
ok, passport = vouch.verify(credential, did_log_fetcher=lambda url: log)
print(ok, passport.iss == did)           # True True
```

`create_log(key, domain, path=None, now=None)` takes an Ed25519 private key, a `Signer`, a key pair or a private JWK, and returns `(did, log_bytes)`. The log has one entry: `updateKeys` is the key (it signs the next entry), `portable` is false, and the DID document lists the same key as `#key-1` under `assertionMethod`. To add entries later (a new key, pre-rotation, deactivation), use the DIF did:webvh tools listed at https://didwebvh.info and sign with the key in `updateKeys`.

## Trusted roots

A did:webvh trusted root is the exact DID, SCID included:

```bash
vouch trust did:webvh:QmXhVjFG6EBTosDastaaHMRypm2qSv4SMGctADsx878Yux:example.com
```

A bare domain always means its did:web, never a did:webvh DID, and a root with a query, path or fragment is refused.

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
from vouch import did_webvh

did = "did:webvh:QmcVV8gJhTXGJBjbTmpfeuUS1GrHyUr8ntX7u4kePMGiFy:example.com"
log = open("test-vectors/did-webvh/example.jsonl", "rb").read()

# Offline: you hand over the bytes, nothing is fetched.
result = did_webvh.verify_did_webvh_log(did, log)
print(result.document.id == did)         # True
print(result.metadata["versionId"])      # 1-QmUni12HE8NGkk9eSmijWiRnJKQqRh7A3mCQQanpKCa6hq
print(result.document.raw["assertionMethod"])  # ['did:webvh:Qm...:example.com#key-1']

# A log that does not belong to this DID is refused with a stable code.
try:
    did_webvh.verify_did_webvh_log(did, log.replace(b"example.com", b"example.org"))
except did_webvh.DIDWebVHError as err:
    print(err.code, "-", err.text)       # invalidDid - the SCID is not the hash of the first entry
```

`test-vectors/did-webvh/example.jsonl` is a log with one entry that lists its key under `assertionMethod`; run the snippets from a checkout of the repository.

`did_webvh.resolve_did_webvh_sync(did, record=RECORD)` (or the async `resolve_did_webvh`) fetches the log over HTTPS and checks it against the record of the highest version seen. Make the record once and pass the same one every time:

```python
RECORD = did_webvh.MemoryVersionRecord()  # make it once, keep it for good

result = did_webvh.resolve_did_webvh_sync(did, record=RECORD, fetch=lambda url: log)
print(RECORD.get(did))                   # 1-QmUni12HE8NGkk9eSmijWiRnJKQqRh7A3mCQQanpKCa6hq
```

`fetch=` hands over the log (a plain function, or an `async` one for `resolve_did_webvh`); leave it out to fetch over HTTPS. `WebvhLimits` sets the limits. Other names: `parse_did_webvh`, `did_webvh_to_url`, `is_did_webvh`, `create_log`, `DEFAULT_RECORD`.

## TypeScript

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
- To create a did:webvh DID, point to `vouch init --webvh` or `did_webvh.create_log`. For updates and key rotation, point to the DIF did:webvh tools.
- Where to read more: Section 6.1.3 of the v1.7 draft specification in `docs/specs/`, and `test-vectors/did-webvh/README.md`.
