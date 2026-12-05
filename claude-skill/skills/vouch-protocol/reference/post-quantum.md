# Post-Quantum Reference

The post-quantum profile of Vouch Protocol is a Data Integrity proof set. The
credential's `proof` is an ARRAY carrying two independent proofs, one
`eddsa-jcs-2022` and one `mldsa44-jcs-2024`, each computed over the same
document with only its own proof configuration. Each proof verifies on its own,
and both must verify for the credential to be accepted.

An issuer can add a third proof, `slhdsa128-jcs-2024` (SLH-DSA, the hash-based
signature of FIPS 205), or use it in place of the ML-DSA-44 proof. The Ed25519
proof is always there. See "SLH-DSA as a second post-quantum proof" below.

## When to use it

- Regulated sectors with PQ migration mandates (NIST CNSA 2.0, NSM-10, CNSSP-15)
- Long-term audit trails (harvest-now-decrypt-later threats)
- Defense in depth: if Ed25519 cryptanalysis appears, ML-DSA-44 still holds

Costs: about 2.5 KB extra per credential, about 3 ms extra signing time
on M-series Apple silicon.

## Cryptosuite identifiers

| Cryptosuite | Algorithm | proofValue encoding |
|---|---|---|
| `eddsa-jcs-2022` | Ed25519 | base58btc multibase (`z`) |
| `mldsa44-jcs-2024` | ML-DSA-44 (FIPS 204) | base64url-nopad multibase (`u`) |
| `slhdsa128-jcs-2024` | SLH-DSA-SHA2-128s (FIPS 205) | base64url-nopad multibase (`u`) |

`mldsa44-jcs-2024` and `slhdsa128-jcs-2024` are the identifiers from the W3C
Quantum-Resistant Cryptosuites work, and that specification is also where the
base64url-nopad proof value encoding comes from. The classical
`eddsa-jcs-2022` suite is specified separately and keeps base58btc.

The earlier `mldsa44-jcs-2026` identifier still verifies and is never emitted.
The earlier composite `hybrid-eddsa-mldsa44-jcs-2026` proof, whose single
`proofValue` concatenated the two signatures, is refused by every verifier as
of 4.0 (a verifier answers "a proof uses an unsupported cryptosuite"). Issue
such credentials again as a proof set.

## Wire format

```json
{
    "proof": [
        {
            "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "verificationMethod": "did:web:agent.example.com#key-1",
            "proofPurpose": "assertionMethod",
            "created": "2026-05-13T10:00:00Z",
            "proofValue": "z..."
        },
        {
            "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
            "type": "DataIntegrityProof",
            "cryptosuite": "mldsa44-jcs-2024",
            "verificationMethod": "did:web:agent.example.com#key-2",
            "proofPurpose": "assertionMethod",
            "created": "2026-05-13T10:00:00Z",
            "proofValue": "u..."
        }
    ]
}
```

The Ed25519 signature is 64 bytes and the ML-DSA-44 signature is 2,420 bytes,
so the two proof values together carry 2,484 bytes of signature.

## How each proof is bound to the document

Each proof is computed over the same unsecured document (the credential with
`proof` removed) combined with that proof's own proof configuration, which is
the standard Data Integrity hashing algorithm. That is what makes a proof
independently verifiable: a verifier takes one proof out of the array, pairs it
with the document, and checks it with no knowledge of the other proof. Because
both proofs cover the same document, an attacker cannot present a different
payload to one algorithm than to the other.

## DID Document layout

Publish both keys side-by-side:

```json
{
    "id": "did:web:agent.example.com",
    "verificationMethod": [
        {
            "id": "did:web:agent.example.com#key-1",
            "type": "JsonWebKey2020",
            "controller": "did:web:agent.example.com",
            "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": "..."}
        },
        {
            "id": "did:web:agent.example.com#key-2",
            "type": "Multikey",
            "controller": "did:web:agent.example.com",
            "publicKeyMultibase": "z4sd..."
        }
    ],
    "assertionMethod": [
        "did:web:agent.example.com#key-1",
        "did:web:agent.example.com#key-2"
    ]
}
```

The Ed25519 key is written as a JsonWebKey2020 method with its JWK, and the
ML-DSA-44 key as a Multikey (base58btc, `z`). The ML-DSA-44 key
carries the registered multicodec `mldsa-44-pub` (`0x1210`), so its Multikey
starts with `z4sd`. The SDKs sign the Ed25519 proof as `#key-1` (a did:key
names it by its key value, `did:key:z6Mk...#z6Mk...`) and the ML-DSA-44 proof
as `#key-2`. The Vouch Protocol `multikey` modules handle
encoding and decoding. Note that the multibase used for a Multikey and the
multibase used for a `proofValue` are set by different specifications, so the
ML-DSA-44 key is `z`-prefixed while the ML-DSA-44 proof value is `u`-prefixed.

## SLH-DSA as a second post-quantum proof

ML-DSA-44 rests on a lattice problem. SLH-DSA rests on SHA-256 alone. If you
want a proof that does not depend on lattices, add the `slhdsa128-jcs-2024`
proof. It is the SLH-DSA-SHA2-128s parameter set of FIPS 205, the one the W3C
Quantum-Resistant Cryptosuites draft names for this cryptosuite.

A proof set is exactly one `eddsa-jcs-2022` proof and one proof of each
post-quantum suite it carries. So there are three sets:

- `eddsa-jcs-2022` and `mldsa44-jcs-2024` (the default)
- `eddsa-jcs-2022` and `slhdsa128-jcs-2024`
- `eddsa-jcs-2022`, `mldsa44-jcs-2024` and `slhdsa128-jcs-2024`

Every proof in the set must verify. A set without the Ed25519 proof, or with
two proofs of one suite, is refused.

What it costs: an SLH-DSA signature is 7,856 bytes, so the credential grows by
about 10.5 KB. Signing is slow, from about a tenth of a second up to a second
depending on the machine, and verifying takes a few milliseconds at most. The
public key is small, 32 bytes.

The SLH-DSA key sits in the `#key-3` slot. Its Multikey is base64url with a
leading `u` (multicodec `0x1220`), the form the draft uses, so it looks like
`uoC...`:

```json
{
    "id": "did:web:agent.example.com#key-3",
    "type": "Multikey",
    "controller": "did:web:agent.example.com",
    "publicKeyMultibase": "uoC..."
}
```

Add the key to a saved identity, then publish it:

```bash
vouch init --domain agent.example.com --add-post-quantum-key --slh-dsa
vouch did-document --did did:web:agent.example.com --post-quantum
```

The first command keeps your existing keys and adds the SLH-DSA key (and the
ML-DSA-44 key, if the identity had none). The key file that `VOUCH_KEY` and the
sidecar's `--key` read then carries all three keys. The second command prints
the DID document with `#key-2` and `#key-3` listed for assertions.

A signer that holds an SLH-DSA key adds the third proof on its own. You can
also choose the post-quantum proofs by name:

```python
signed = signer.sign_hybrid(action="read", target="files", resource="https://files.example/x")
# proofs: eddsa-jcs-2022, mldsa44-jcs-2024, slhdsa128-jcs-2024

signed = signer.sign_hybrid(
    action="read", target="files", resource="https://files.example/x",
    suites=["slhdsa128-jcs-2024"],
)
# proofs: eddsa-jcs-2022, slhdsa128-jcs-2024
```

In TypeScript pass `slhdsa128SecretKey` to the `Signer` and, to choose,
`postQuantumSuites` to `signHybrid`. In Go set `SLHDSA128SecretKey` in
`signer.Config` and `PostQuantumSuites` in `SignOptions`. The Go sidecar reads
the key from the key file or the saved identity.

A verifier finds the SLH-DSA key in the issuer's DID document, or you hand it
over (`slhdsa128_public_key=` in Python, `slhdsa128PublicKey` in TypeScript,
`WithSLHDSA128PublicKey` in Go). Without the key, a set that carries the proof
is not valid ("no SLH-DSA key to check the post-quantum proof with").

The same downgrade rule applies as for ML-DSA-44. When the issuer's DID
document publishes an SLH-DSA key for assertions, or you hand one over, the
SLH-DSA proof is required: a set without it is refused ("the credential's
proofs do not include a required cryptosuite"), so nobody can strip the proof
off a credential and pass the rest.

SLH-DSA runs on the Rust core in every SDK. Robot credentials, fleet chains
and status lists carry the Ed25519 and ML-DSA-44 pair.

### Requiring suites in the policy

A verifier can name the suites every credential must carry, in
`vouch-policy.json`:

```json
{
  "version": 1,
  "credential": { "requireSuites": ["eddsa-jcs-2022", "mldsa44-jcs-2024"] }
}
```

The names are `eddsa-jcs-2022`, `mldsa44-jcs-2024` and `slhdsa128-jcs-2024`.
A credential whose proofs lack one of them is refused with "the credential's
proofs do not include a required cryptosuite", before any signature is
checked. Leave the setting out and nothing changes. The same rule is
`require_suites=` in Python, `requireSuites` in TypeScript and
`WithRequireSuites` in Go.

### Pinning post-quantum keys

A policy can pin an issuer's post-quantum keys next to its Ed25519 key, in
`trust.keys`:

```json
{
  "version": 1,
  "trust": {
    "keys": {
      "did:web:agent.example.com": {
        "ed25519": "z6Mk...",
        "mldsa44": "z...",
        "slhdsa128": "u..."
      }
    }
  }
}
```

A pinned post-quantum key checks that suite's proof, and the issuer's
credentials, and every grant it issues, must then carry it. An SLH-DSA
Multikey starts with `u`; the other two start with `z`. Without a policy,
hand the verifier the key (`slhdsa128_public_key=` in Python,
`slhdsa128PublicKey` in TypeScript, `WithSLHDSA128PublicKey` in Go) or answer
it from your own lookup (`slhdsa128_key_resolver=`, `slhdsa128KeyResolver`,
`WithSLHDSA128KeyResolver`). A key your lookup answers for a DID counts the
same as a pinned key: that DID's credentials and grants must carry its proof,
so it cannot be stripped off. A lookup that answers nothing for a DID
requires nothing of it.

`requireSuites` (`credential.requireSuites` in the policy) holds for every
grant in a delegation chain as well as for the credential. A status list
decides revocation for a verifier that requires post-quantum proofs only when
it carries the ML-DSA-44 proof too; `sign_status_list` signs one that way when
the issuer holds an ML-DSA-44 key.

## What a verifier does

| Verifier | Behavior |
|---|---|
| Understands `eddsa-jcs-2022` only | Picks that proof out of the array and validates it on its own |
| Understands `mldsa44-jcs-2024` only | Picks that proof out of the array and validates it on its own |
| Vouch Protocol verification | Validates both proofs, and accepts the credential when both pass |

Verifiers iterate the `proof` array and match on `cryptosuite`, so a verifier
that has not adopted ML-DSA-44 yet still gets a meaningful classical result
from the same credential.

### Verifying with `vouch.verify`

`vouch.verify` (Python) and `Verifier.verify` (TypeScript) verify a proof set
directly. Pass the issuer's ML-DSA-44 key, or publish it in the issuer's DID
document, and both the Ed25519 proof and the ML-DSA-44 proof must verify.

```python
import vouch

ok, passport = vouch.verify(signed, mldsa44_public_key=mldsa_pub)
```

```ts
// Ed25519 key, clock skew in seconds, then the ML-DSA-44 key in the options.
const result = await Verifier.verify(signed, edPublicKey, 30, { mldsa44PublicKey: mldsaPub });
```

Without an ML-DSA-44 key, and with none in the issuer's DID document, the
answer is not valid ("no ML-DSA-44 key to check the post-quantum proof with").
When you pass only the Ed25519 key, Python raises `MissingMLDSA44KeyError`,
which says which key to supply.

The verifier also refuses a downgrade. When you supply an ML-DSA-44 key, set
`require_post_quantum=True`, or the issuer's DID document publishes an
ML-DSA-44 key under `assertionMethod`, a credential with only a classical proof
is refused ("a post-quantum proof is required"). The ML-DSA-44 key you supply
is the credential issuer's, so it requires the post-quantum proof on the
credential itself. A delegation grant needs its post-quantum proof when the
post-quantum profile is required, when `requireSuites` names it, or when the
grant issuer's own ML-DSA-44 key is known (pinned, from
`mldsa44_key_resolver=`, or from its DID document).

## Issuing post-quantum credentials

### Python

```bash
pip install vouch-protocol
```

The post-quantum library is bundled, so there is nothing else to install.

```python
import vouch
from vouch import generate_identity, Signer

keys = generate_identity("agent.example.com")
signer = Signer(private_key=keys.private_key_jwk, did=keys.did)
signed = signer.sign_hybrid(
    action="submit_claim",
    target="claim:HC-001",
    resource="https://insurance.example.com/claims/HC-001",
)

# The credential carries two proofs, so the verifier needs the ML-DSA-44 key
# too. A did:web DID lists it in its DID document (`vouch did-document
# --post-quantum` writes that version). For a local check, pass it:
ok, passport = vouch.verify(
    signed,
    public_key=keys.public_key_jwk,
    mldsa44_public_key=signer.public_key_mldsa44(),
)
```

### TypeScript

```bash
npm install @vouch-protocol-official/sdk
```

```ts
import { Signer, generateIdentity } from '@vouch-protocol-official/sdk';

const keys = await generateIdentity('agent.example.com');
const signer = new Signer({ privateKey: keys.privateKeyJwk, did: keys.did! });
const signed = await signer.signHybrid({
  intent: {
    action: 'submit_claim',
    target: 'claim:HC-001',
    resource: 'https://insurance.example.com/claims/HC-001',
  },
});
// The signer makes its ML-DSA-44 key on first use. Give the verifier its public
// half with signer.publicKeyMLDSA44() (see the verification example above).
```

The example uses top-level `await`: save it as a `.mts` file, or as a `.ts` file
in a package with `"type": "module"`.

### Go

Post-quantum signing is built into the sidecar:

Turn it on in the sidecar's policy file (`vouch-policy.json`) with
`signing.hybrid`, then start the sidecar with that policy:

```json
{
  "version": 1,
  "signing": { "hybrid": true }
}
```

```bash
vouch-sidecar --did <your DID> --policy vouch-policy.json
```

(Your policy also needs the rules that let the sidecar sign, as `vouch onboard`
writes them. `vouch policy check vouch-policy.json` prints the effective
policy.) All `/sign` requests now produce credentials carrying the proof set. A verifier
needs the ML-DSA-44 key to check it: for a did:web identity, host the DID
document that lists both keys (`vouch did-document --post-quantum` writes it).
A did:key carries only the Ed25519 key, so a verifier is given the ML-DSA-44
key directly (`mldsa44_public_key=` in Python, `mldsa44PublicKey` in
TypeScript).

The sidecar signs with the two keys saved in your identity. If the identity is
locked with a passphrase, the sidecar opens it with `VOUCH_KEY_PASSPHRASE`, or
asks for the passphrase when you run it in a terminal. A cloud key (`kms:`)
signs Ed25519 proofs only, so it cannot be combined with `signing.hybrid`, and
`/sign/hybrid` with a cloud key answers 409. `vouch init`
creates both keys, the Ed25519 key and the ML-DSA-44 key, and saves them together,
so the same pair signs on every start and the `#key-2` you publish stays true.
The sidecar does not add a post-quantum key to an older identity on its own.
For an identity made before the second key was saved, upgrade the package
(`pip install -U vouch-protocol`), run
`vouch init --domain <your domain> --add-post-quantum-key` (or
`--did <your DID>` in place of `--domain`, for any identity), and then set
`signing.hybrid`. The command keeps your existing key and adds the new one.
`vouch sidecar` and `vouch-sidecar-ts` only find and start the Go binary, so
they read the same policy and use the same saved keys.

A policy can also require the proof set from callers with
`credential.requirePostQuantum`, so a guard refuses a credential that carries
only the classical proof. `credential.requireSuites` names the exact suites a
credential must carry (see "Requiring suites in the policy" above).

## Test vector

The post-quantum vectors every SDK runs:

- `test-vectors/proof-set/vector.json`: proof sets of `eddsa-jcs-2022` and
  `mldsa44-jcs-2024`, with the expected answer for each case.
- `test-vectors/proof-set/all-suites.json`: a credential that carries all three
  proofs, and what a verifier answers when a key or a proof is missing.
- `test-vectors/slhdsa128-jcs-2024/vector.json`: SLH-DSA keys, signatures
  (valid, tampered, wrong key, truncated), Multikeys and credentials, plus the
  W3C draft's own test vector.
- `test-vectors/require-suites/vector.json`: the `requireSuites` setting.
- `test-vectors/hybrid-eddsa-mldsa44/vector.json`: a refusal vector. It holds a
  credential with the earlier composite proof, both signatures valid, and
  every verifier refuses it.

ML-DSA-44 and SLH-DSA signing use fresh randomness, so two signatures over one
message differ. The vectors are checked by verifying, never by comparing
signature bytes.

## Migration sequence

The proof set is the middle step in a three-phase migration aligned with NIST
CNSA 2.0:

1. **Current**: classical Ed25519 default, the post-quantum proof set OPTIONAL
2. **As CNSA 2.0 phase-in advances**: the proof set becomes RECOMMENDED for regulated sectors
3. **Long-term**: classical-only signatures reach end-of-life; the proof set or a pure-PQ proof REQUIRED

Implementers in regulated sectors should adopt the proof set TODAY for
credentials that need long retention (multi-year audit trails). Classical-only
remains fine for short-lived ephemeral credentials.

## Implementation files

| File | Language | Purpose |
|---|---|---|
| `vouch/crypto/data_integrity_hybrid.py` | Python | Build and verify the proof set |
| `packages/sdk-ts/src/data-integrity-hybrid.ts` | TypeScript | Same surface |
| `go-sidecar/signer/data_integrity_hybrid.go` | Go | Same surface, uses Cloudflare CIRCL |
| `core/vouch-core/src/hybrid.rs` | Rust core | Same surface, feeds the wrapper SDKs and WASM |

The full implementation guide is at `docs/hybrid-pq-implementation-guide.md`.

## Performance numbers

On Apple M2 (2024):

| Operation | Ed25519 only | Post-quantum proof set |
|---|---|---|
| Sign | ~50 µs | ~3 ms |
| Verify | ~150 µs | ~3 ms |
| Credential size | ~700 bytes | ~3.2 KB |

The proof set is ~20-60x slower for signing and ~5x bigger on the wire. For
most agent workflows (one credential per minute or less), this is acceptable.
For high-throughput inner loops (>100 credentials/second), consider
classical-only and rotate the underlying key more frequently.

## HTTP header size

A credential carrying the proof set is about 3 KB, and a delegation chain adds
the grants it carries. Send it in the `Vouch-Credential` header, as for any
credential. A guard accepts a header up to the policy's `credential.maxBytes`
(256 KiB by default). Many HTTP servers and proxies limit one header to 8 KiB or
16 KiB, so raise that limit on every server and proxy on the path to fit the
largest credential you accept. The guards read the credential from the header
only, not from the request body.

## Common errors

- **`pip install vouch-protocol` has to build `pqcrypto` from source**: the
  package ships prebuilt wheels for mainstream platforms, so this only happens
  on an unusual one. Install a C compiler and the Python headers (on Ubuntu,
  `apt install build-essential python3-dev`) and retry.
- **Verifier reads only the first proof**: `proof` is an array under this
  profile. Iterate it and match on `cryptosuite`.
- **Verifier decodes every proof value as base58**: decode by the multibase
  prefix instead. `eddsa-jcs-2022` proof values start with `z` (base58btc) and
  `mldsa44-jcs-2024` and `slhdsa128-jcs-2024` proof values start with `u`
  (base64url-nopad).
- **"a proof uses an unsupported cryptosuite"**: the credential carries the
  earlier composite `hybrid-eddsa-mldsa44-jcs-2026` proof, or another suite no
  verifier accepts. Issue it again as a proof set.
