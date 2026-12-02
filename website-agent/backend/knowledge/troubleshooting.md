# Troubleshooting Reference

Common errors during integration, with diagnoses and fixes.

## Installation

### `pip install vouch-protocol` fails while building `pqcrypto`

Cause: the post-quantum library `pqcrypto` ships prebuilt wheels for mainstream
platforms. On an unusual one, pip builds it from source, which needs a C
compiler and the Python headers.

- macOS: `xcode-select --install` then retry
- Ubuntu/Debian: `apt install build-essential python3-dev` then retry
- Windows: install Visual C++ Build Tools or use WSL

### `npm install @vouch-protocol-official/sdk` fails on Node 16

The SDK requires Node 18+. Upgrade Node.

### Go build error: `package github.com/cloudflare/circl/sign/mldsa/mldsa44`

Make sure `go mod tidy` has run. The post-quantum signer uses Cloudflare's
CIRCL library; it's a transitive dependency that's fetched on first
build.

## Signing

### "intent.target is REQUIRED" (or `action`, or `resource`)

The credential's `intent` is missing one of `action`, `target`, or
`resource`. All three are required. Empty strings count as missing.

```python
# Wrong:
signer.sign(intent={"action": "submit"})

# Right:
signer.sign(intent={
    "action": "submit_claim",
    "target": "claim:HC-001",
    "resource": "https://insurance.example.com/claims/HC-001",
})
```

### Signature byte length is wrong

Ed25519 signatures are always exactly 64 bytes (raw). After multibase
base58btc encoding with the `z` prefix, expect ~88 characters. If you
see a different length, check that you are reading the Data Integrity
proof.proofValue, not a raw or double-encoded signature.

Under the post-quantum profile the credential carries two proof values: a
64-byte Ed25519 signature in base58btc (`z` prefix) and a 2,420-byte ML-DSA-44
signature in base64url-nopad multibase (`u` prefix).

### "DID Document not found" when signing

Signing doesn't need the DID Document; verification does. If you see
this error during signing, your SDK is incorrectly trying to verify
the just-signed credential. Check that you're using `sign`,
not a misconfigured roundtrip helper.

## Verification

### No key to check the signature with

A verifier never reports a credential valid without checking its proof. It
uses the key you pass (`public_key=` in Python, the second argument in
TypeScript, `--key` on the command line), or finds it: a did:key carries its
key, and a did:web key comes from the issuer's DID document. When neither
works, the credential is refused. The Python and TypeScript SDKs give the
reason as "no key to check the signature with", and the `vouch verify` command
says the same in a sentence that names the DID and the fix. For a did:web
issuer, the fixes are to host its DID document (`vouch did-document` writes
it), to use a did:key identity, or to pass the key. Common causes:

- did:web URL doesn't resolve: check `https://{domain}/.well-known/did.json`
  returns a valid JSON document
- TLS certificate problems: did:web requires valid HTTPS
- DNS not yet propagated: test with `curl` directly first
- Local-only did:web: the verifier fetches DID documents from public https
  addresses only, so `did:web:localhost` never resolves. For local testing,
  use a did:key identity, or pass the key with `public_key=`

```bash
# Sanity check
curl https://agent.example.com/.well-known/did.json
```

### "a proof's verificationMethod does not belong to the issuer"

Every proof must name a verification method of the issuer's own DID, with
`proofPurpose: assertionMethod` (otherwise: "a proof's purpose is not
assertionMethod"). For a did:web issuer the method must also be in the DID
document, with the document's `id` and the method's `controller` equal to the
DID, and listed under `assertionMethod`. If the key was rotated and the
credential was signed with the old one, the verifier refuses it. A verifier
caches resolved keys for 5 minutes; `Verifier().clear_cache()` drops them.

### "the signature does not verify"

The signature math failed. Common causes:

- Credential was tampered with after signing
- JCS canonicalization mismatch: SDK versions differ in canonicalization
  rules. Run test vectors at `test-vectors/jcs/` to identify the
  divergence
- Wrong public key: the DID Doc has a key, but it's not the one that
  signed this credential (key rotation gap)
- Proof set read as a single proof: under the post-quantum profile `proof` is
  an array. Iterate it and match on `proof.cryptosuite`

### "the credential expired" (or "the credential is not yet valid")

The verifier's time, give or take the clock skew (30 seconds by default, at
most 120), is outside `validFrom` to `validUntil`. If this is unexpected:

- Clock skew between issuer and verifier (check system NTP)
- Credential reused beyond its validity window (refresh)
- For long-running agents, use SessionVoucher with shorter intent
  credentials

### "this credential was already used"

Vouch Protocol remembers every short-lived credential it accepts until it expires, so it can never be used twice. If you run more than one server, give them one shared store. The verifier remembers a credential by its issuer and a
SHA-256 of its proof value until `validUntil` plus the skew. Either:

- Someone presented the same credential again
- A legitimate retry reused the credential (the caller should sign a fresh one)
- Your own code verified the same credential twice with two verifiers: reuse
  one verifier, or pass `replay_store=False` to the inner check
- Several servers each kept their own store: give them one shared store
  (`replay_store=RedisNonceTracker(...)`)

"the replay store could not answer" means the store failed, so the
credential was refused.

### A long-lived credential verifies every time it is shown

Vouch Protocol remembers every short-lived credential it accepts until it expires, so it can never be used twice; long-lived ones such as badges are meant to be shown many times. Single use covers credentials valid for 12 hours
or less, which is every action credential (the sidecar caps validity at an
hour, and the default is 5 minutes). A credential valid for longer, such as a
contributor badge or a certificate, is accepted without being remembered.
`max_replay_window=` (seconds) moves that line.

### "revoked", "suspended" or "status_unavailable"

The credential's `credentialStatus` was checked (verifiers do this by
default). `revoked` or `suspended` means the issuer set the bit. To confirm,
fetch the list again with `fetcher.get(url, force_refresh=True)`.
`status_unavailable` means the list could not be fetched or checked: see the
Revocation reference.

### "issuer_revoked" or "revocation_unavailable"

From `verify_agent_call_async` with a revocation registry. `issuer_revoked`
means the signing DID is in the registry. `revocation_unavailable` means the
registry could not answer, so the call was refused.

### "credentialSubject.vouchVersion is missing or not supported"

The credential has no `vouchVersion`, or one this verifier does not know.
Every credential the SDKs issue carries `"1.0"`.

### "intent.resource is missing or is not a non-empty string"

`intent.resource` must be a non-empty string: a URL, or a relative name such
as `reports/q3.txt`.

### The chain's starting point is not trusted

The credential carries a delegation chain, and no trusted roots were given.
The refusal names the chain's root DID and the `vouch trust` command that
trusts it, in `vouch verify` and in the Python and TypeScript `verify`. Pass
`trusted_roots=[<root DID>]`, run `vouch trust <root DID>` once, or set
`VOUCH_TRUSTED_ROOTS` for a service. A refusal that adds "it is not one of
the trusted roots" means trusted roots were given and the chain starts
somewhere else.

### A delegation reason

A link in the chain failed verification. The reasons:

- `delegation_link_tampered`: a link's `parentProofValue` doesn't match
  the signed grant it carries. The chain was reassembled incorrectly.
- `verifier_budget_exceeded`: the chain is larger than 1 MiB, or crossed a
  budget the caller set (depth, cumulative validity, or the number of
  caveats). There is no fixed depth limit.
- `untrusted_principal`: the chain root isn't in the verifier's trust set.
- `delegation_signature_invalid`: the signed grant a link carries
  (`parentCredential`) failed signature verification.
- `delegation_subject_mismatch`: the grant names a different delegate than
  the link's subject. Issue grants with `vouch.delegate(..., to=did)`.
- `delegation_expired` / `delegation_not_yet_valid`: a grant is outside its
  validity window.
- `scope_exceeds_parent:<dimension>`: a step is broader than the one before
  it on action, target, resource, time, rate, or policy.
- `delegation_issuer_key_unresolved`: the grantor's key could not be found.
  Pass `trusted_roots=` or `key_resolver=` for grantors that are not
  `did:key`. The `vouch verify` command says which DID it could not find a
  key for, and the fix: host that DID's document (`vouch did-document`), use a
  did:key identity, or pass `--key`.

## Cross-language

### "Same input, different proofValue across languages"

JCS canonicalization disagreement. Run the test vectors at
`test-vectors/jcs/vectors.json` against all three SDKs; identify the
divergence. Common causes:

- Floats / integers: JCS has specific rules for numeric formatting
- Unicode escape sequences: JCS uses specific escaping
- Key ordering: must be lexicographic at every nesting level
- Whitespace: JCS strips all insignificant whitespace

### Python signs, TypeScript can't verify

Check `proof.cryptosuite`. If it's `mldsa44-jcs-2024`, update the TypeScript
SDK to 4.3.0 or later, which includes post-quantum support.

### Go signs, but the multibase prefix differs

Go's `compress/flate` produces a different DEFLATE stream from Python's
zlib for BitstringStatusList. Both decode to the same bitstring, but
the encoded form differs. The spec requires equivalence of the
decompressed bitstring, not the gzip envelope. Verification works
across both.

## Sidecar

### Sidecar refuses to start

- Port already in use: `netstat -an | grep 8877`
- DID not resolvable: see "No key to check the signature with" above
- Key file unreadable: check permissions and ownership
- Identity file reported as damaged: restore the file from a backup. The
  Python, Go and TypeScript readers all refuse the same files, and the message
  says why:
  - "its 'encrypted' member is not true or false"
  - "its public key does not match its private key"
  - "it is not a regular file", "it is too large" (over 1 MiB) or "it is not
    UTF-8 text"
  - "it is not valid JSON", which includes NaN and Infinity
  - "it repeats a member name"
  - "it is nested too deeply (more than 64 levels)"
  - "it holds a number that is too long" (more than 4300 digits)
  - "its passphrase settings are malformed" or "its passphrase settings ask
    for too much memory or time"
- Run with `--verbose` for startup details

### Sidecar answers 500 "signing failed: the cloud key service did not sign"

The cloud key service refused to sign, or did not answer within 10 seconds. The
sidecar's log has the service's error. Check that the caller has `kms:Sign` (AWS)
or `roles/cloudkms.signerVerifier` (Google) on the key, and that the sidecar can
reach the service.

### Calls to sidecar hang

- Sidecar process crashed: check logs
- Network policy blocking: verify connectivity with `curl http://localhost:8877/health`
- TLS handshake at the network boundary: if sidecar is over network,
  ensure TLS certificate is valid

### `vouch run` stops with exit code 125

The launcher refused the policy, or the kernel cannot enforce the fence.

- Check the kernel: `vouch run` needs Linux 5.13 or newer with Landlock
  enabled. `python -c "from vouch.fence import landlock_abi; print(landlock_abi())"`
  prints 0 when the fence cannot be enforced.
- A workspace that contains `~/.vouch` is refused. Pick the project folder.
- If the program lives outside the system folders, add it with `--rx`.
  The error names the folder to add.

### Sidecar signs but verifier rejects

Sidecar's DID and the verifier's expected issuer don't match. Verify:

```bash
curl http://localhost:8877/did
# Should match the `issuer` field in produced credentials
```

## Performance

### Slow verification (> 100 ms per credential)

- did:web resolution on every call: the verifier caches resolved keys for
  5 minutes, so reuse one process, or pass the key (`public_key=`) or a
  `key_resolver`
- A shared Redis replay store adds one round trip per credential: run Redis
  close to the verifier
- Status lists fetched on every verification: reuse one `StatusListFetcher`
  (it caches for 300 seconds) and pass it as `status_fetch=fetcher.get`

### Slow signing

- The post-quantum profile (3 ms per credential) vs classical (50 µs): expected
- Cold start cost on first sign: subsequent are faster
- KMS-backed signing has network RTT: about 30-50 ms per sign for AWS
  KMS in same region

### Memory growth in long-running verifier

- The verifier's built-in replay store is in memory and holds at most
  1,000,000 live credentials. When it is full it first drops expired entries,
  then refuses new credentials rather than forget a live one, so for heavy
  traffic use the shared Redis store
- The verifier's key cache holds at most 1,024 DIDs
- The status list cache holds at most `max_cache_entries` lists (1,024 by
  default) on `StatusListFetcher`

## Debugging tools

### Print the signing input (for signature debugging)

The `eddsa-jcs-2022` signing input is 64 bytes: the SHA-256 of the canonical
proof configuration, then the SHA-256 of the canonical credential without its
proof.

```python
from vouch.data_integrity import hash_data

unsigned_proof = {k: v for k, v in signed["proof"].items() if k != "proofValue"}
print(hash_data(signed, unsigned_proof).hex())
```

### Diff two implementations' output

```bash
python -c "import json,sys; from vouch.jcs import canonicalize; sys.stdout.buffer.write(canonicalize(json.load(sys.stdin)))" < credential.json > python.bin
node -e "const {canonicalize}=require('@vouch-protocol-official/sdk'); process.stdout.write(Buffer.from(canonicalize(JSON.parse(require('fs').readFileSync(0,'utf8')))))" < credential.json > ts.bin
cmp python.bin ts.bin
```

### Run the shared test vectors

```bash
pytest tests/test_proof_set_vector.py tests/test_hybrid_interop.py
```

## When to file an issue

- Cross-language verification fails on a credential you can share
- A claimed-supported integration (LangChain, CrewAI, etc.) errors
- A test vector fails reproducibly on a clean checkout
- Documentation contradicts behavior

Repo: https://github.com/vouch-protocol/vouch/issues

## When to ask in Discord

- "How would you model X with Vouch?"
- "Is the Heartbeat Protocol overkill for my use case?"
- "Which KMS backend would you pick for Y?"

Discord: https://discord.gg/mMqx5cG9Y
