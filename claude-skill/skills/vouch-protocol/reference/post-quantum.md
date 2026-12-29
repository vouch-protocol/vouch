# Post-Quantum Reference

The post-quantum profile signs a credential twice: once with today's
signature (Ed25519) and once with a signature built to survive quantum
computers (ML-DSA-44). Use it when a credential must stay trustworthy for
years.

Think of a document with two locks from two different makers. If one lock is
ever picked, the other still holds.

In technical terms, it's a Data Integrity proof set. The credential's `proof`
is an ARRAY carrying two independent proofs:

- one `eddsa-jcs-2022` proof, and
- one `mldsa44-jcs-2024` proof.

Each is computed over the same document, with only its own proof configuration.
Each proof verifies on its own, and both must verify for the credential to be
accepted.

An issuer can add a third proof, `slhdsa128-jcs-2024` (SLH-DSA, the hash-based
signature of FIPS 205), or use it in place of the ML-DSA-44 proof. The Ed25519
proof is always there. See "SLH-DSA as a second post-quantum proof" below.

## When to use it

- **Regulated sectors** with post-quantum (PQ) migration mandates (NIST CNSA 2.0, NSM-10, CNSSP-15).
- **Long-term audit trails.** Someone could record data now and break it later, once quantum computers exist (harvest-now-decrypt-later).
- **Defense in depth.** If someone finds a way to break Ed25519, ML-DSA-44 still holds.

What it costs: about 2.5 KB extra per credential, and about 3 ms extra signing
time on M-series Apple silicon.

## Cryptosuite identifiers

A cryptosuite is a named recipe for signing. These are the three Vouch Protocol uses:

| Cryptosuite | Algorithm | proofValue encoding |
|---|---|---|
| `eddsa-jcs-2022` | Ed25519 | base58btc multibase (`z`) |
| `mldsa44-jcs-2024` | ML-DSA-44 (FIPS 204) | base64url-nopad multibase (`u`) |
| `slhdsa128-jcs-2024` | SLH-DSA-SHA2-128s (FIPS 205) | base64url-nopad multibase (`u`) |

`mldsa44-jcs-2024` and `slhdsa128-jcs-2024` are the identifiers from the W3C
Quantum-Resistant Cryptosuites work. That specification is also where the
base64url-nopad proof value encoding comes from. The classical
`eddsa-jcs-2022` suite is specified separately and keeps base58btc.

Older identifiers:

- The earlier `mldsa44-jcs-2026` identifier still verifies, and is never
  emitted.
- The earlier composite `hybrid-eddsa-mldsa44-jcs-2026` proof put both
  signatures into a single `proofValue`. As of 4.0, every verifier refuses it
  (a verifier answers "a proof uses an unsupported cryptosuite"). Issue such
  credentials again as a proof set.

## Wire format

This is how the two proofs look inside a credential:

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

The Ed25519 signature is 64 bytes and the ML-DSA-44 signature is 2,420 bytes.
So the two proof values together carry 2,484 bytes of signature.

## How each proof is bound to the document

Each proof is computed over the same unsecured document (the credential with
`proof` removed), combined with that proof's own proof configuration. This is
the standard Data Integrity hashing algorithm.

That's what lets each proof be checked on its own. A verifier takes one proof
out of the array, pairs it with the document, and checks it without knowing
anything about the other proof.

Both proofs cover the same document. So an attacker can't show one algorithm a
different payload than the other.

## DID Document layout

The issuer's DID document (the public file that lists its keys) publishes both
keys side by side:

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

- The Ed25519 key is written as a JsonWebKey2020 method with its JWK.
- The ML-DSA-44 key is written as a Multikey (base58btc, `z`). It carries the
  registered multicodec `mldsa-44-pub` (`0x1210`), so its Multikey starts with
  `z4sd`.
- The SDKs sign the Ed25519 proof as `#key-1` and the ML-DSA-44 proof as
  `#key-2`. A did:key names the Ed25519 key by its key value instead,
  `did:key:z6Mk...#z6Mk...`.
- The Vouch Protocol `multikey` modules handle encoding and decoding.

One thing that trips people up: the multibase prefix for a Multikey and the one
for a `proofValue` are set by different specifications. So the ML-DSA-44 key
starts with `z`, while the ML-DSA-44 proof value starts with `u`.

## SLH-DSA as a second post-quantum proof

Use SLH-DSA when you want a post-quantum proof that rests on a different kind
of math. ML-DSA-44 rests on a lattice problem. SLH-DSA rests on SHA-256 alone.
So if you want a proof that doesn't depend on lattices, add the
`slhdsa128-jcs-2024` proof.

It's the SLH-DSA-SHA2-128s parameter set of FIPS 205, the one the W3C
Quantum-Resistant Cryptosuites draft names for this cryptosuite.

A proof set is exactly one `eddsa-jcs-2022` proof, plus one proof of each
post-quantum suite it carries. So there are three possible sets:

- `eddsa-jcs-2022` and `mldsa44-jcs-2024` (the default)
- `eddsa-jcs-2022` and `slhdsa128-jcs-2024`
- `eddsa-jcs-2022`, `mldsa44-jcs-2024` and `slhdsa128-jcs-2024`

Every proof in the set must verify. A set without the Ed25519 proof, or with
two proofs of one suite, is refused.

What it costs:

- An SLH-DSA signature is 7,856 bytes, so the credential grows by about 10.5 KB.
- Signing is slow: from about a tenth of a second up to a second, depending on
  the machine.
- Verifying takes a few milliseconds at most.
- The public key is small, 32 bytes.

The SLH-DSA key sits in the `#key-3` slot. Its Multikey is base64url with a
leading `u` (multicodec `0x1220`), the form the draft uses. So it looks like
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

1. The first command keeps your existing keys and adds the SLH-DSA key. It
   also adds the ML-DSA-44 key, if the identity had none. The key file that
   `VOUCH_KEY` and the sidecar's `--key` read then carries all three keys.
2. The second command prints the DID document with `#key-2` and `#key-3`
   listed for assertions.

`sign_post_quantum` (new in 4.5.0; on 4.4.1 use `sign_hybrid`) always makes the Ed25519 proof and the ML-DSA-44 proof. A
signer that holds an SLH-DSA key adds the third proof, SLH-DSA, by itself. Its
earlier name, `sign_hybrid`, still works and makes the same proofs. You can also
choose the post-quantum proofs by name with `post_quantum_suites=` (new in 4.5.0; on 4.4.1 use `suites=`) (earlier
name `suites=`):

```python
signed = signer.sign_post_quantum(action="read", target="files", resource="https://files.example/x")
# proofs: eddsa-jcs-2022, mldsa44-jcs-2024, slhdsa128-jcs-2024

signed = signer.sign_post_quantum(
    action="read", target="files", resource="https://files.example/x",
    post_quantum_suites=["slhdsa128-jcs-2024"],
)
# proofs: eddsa-jcs-2022, slhdsa128-jcs-2024
```

With an `Agent`, the short way is one call. `agent.add_post_quantum_key()` adds
a post-quantum key to an identity that has none, saves it where the identity is
saved and keeps the DID. A new `Agent` holds its ML-DSA-44 key from the start.

```python
agent = Agent()
agent.add_post_quantum_key("slhdsa128-jcs-2024")
signed = agent.sign_post_quantum(action="read", target="files", resource="https://files.example/x")
ok, passport = agent.verify(signed, require_post_quantum=True)
```

`Agent.from_backend(did, public_key, sign)` is an identity whose Ed25519 key stays
in a cloud key service or a hardware key. Each credential is checked against
`public_key` before it is handed out. New in the next release: `add_post_quantum_key`,
`sign_post_quantum` and `from_backend` on an `Agent`.

In other languages:

- **TypeScript:** pass `slhdsa128SecretKey` to the `Signer`. To choose suites,
  pass `postQuantumSuites` to `signPostQuantum`.
- **Go:** set `SLHDSA128SecretKey` in `signer.Config` and `PostQuantumSuites`
  in `SignOptions`. The Go sidecar reads the key from the key file or the saved
  identity.

A verifier finds the SLH-DSA key in the issuer's DID document, or you hand it
over (`slhdsa128_public_key=` in Python, `slhdsa128PublicKey` in TypeScript,
`WithSLHDSA128PublicKey` in Go). Without the key, a set that carries the proof
isn't valid ("no SLH-DSA key to check the post-quantum proof with").

The same downgrade rule applies as for ML-DSA-44. A downgrade is someone
stripping the stronger proof off and passing the rest. When the issuer's DID
document publishes an SLH-DSA key for assertions, or you hand one over, the
SLH-DSA proof is required. A set without it is refused ("the credential's
proofs do not include a required cryptosuite").

SLH-DSA runs on the Rust core in every SDK. Robot credentials and
fleet chains carry the Ed25519 and ML-DSA-44 pair.

### Requiring suites in the policy

A verifier can name the suites every credential must carry. It does this in
`vouch-policy.json`:

```json
{
  "version": 1,
  "credential": { "requireSuites": ["eddsa-jcs-2022", "mldsa44-jcs-2024"] }
}
```

- The names are `eddsa-jcs-2022`, `mldsa44-jcs-2024` and `slhdsa128-jcs-2024`.
- A credential whose proofs lack one of them is refused with "the credential's
  proofs do not include a required cryptosuite", before any signature is
  checked.
- Leave the setting out and nothing changes.
- The same rule is `require_suites=` in Python, `requireSuites` in TypeScript
  and `WithRequireSuites` in Go.

### Pinning post-quantum keys

Pinning means writing down exactly which keys you expect from an issuer. A
policy can pin an issuer's post-quantum keys next to its Ed25519 key, in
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

- A pinned post-quantum key checks that suite's proof. The issuer's
  credentials, and every grant it issues, must then carry that proof.
- An SLH-DSA Multikey starts with `u`. The other two start with `z`.
- Without a policy, you have two choices:
  - hand the verifier the key (`slhdsa128_public_key=` in Python,
    `slhdsa128PublicKey` in TypeScript, `WithSLHDSA128PublicKey` in Go), or
  - answer it from your own lookup (`slhdsa128_key_resolver=`,
    `slhdsa128KeyResolver`, `WithSLHDSA128KeyResolver`).
- A key your lookup answers for a DID counts the same as a pinned key. That
  DID's credentials and grants must carry its proof, so it can't be stripped
  off. A lookup that answers nothing for a DID requires nothing of it.

`requireSuites` (`credential.requireSuites` in the policy) holds for every
grant in a delegation chain, as well as for the credential.

### One form of proof per issuer

A DID that signs grants or status lists (the published list of cancelled
credentials) uses one form of proof on all of them:

- **Ed25519 alone.** The default, for `sign` and for `sign_status_list`. Right
  for a did:key, and for a did:web whose document lists the Ed25519 key only.
- **Ed25519 and the post-quantum proofs.** For an issuer whose document
  publishes a post-quantum key, or whose key is pinned in `trust.keys`. Sign
  grants with `sign_post_quantum` and the list with `post_quantum=True`. Do that
  first, and publish the key after it.

A verifier refuses a grant or a list when a post-quantum proof is missing that
the issuer's known keys call for, and when there is one whose key it does not
know. The guard's log line says which of the two it was.

## What a verifier does

A verifier checks the proofs it understands:

| Verifier | Behavior |
|---|---|
| Understands `eddsa-jcs-2022` only | Picks that proof out of the array and validates it on its own |
| Understands `mldsa44-jcs-2024` only | Picks that proof out of the array and validates it on its own |
| Vouch Protocol verification | Validates both proofs, and accepts the credential when both pass |

Verifiers go through the `proof` array and match on `cryptosuite`. So a
verifier that doesn't support ML-DSA-44 yet still gets a useful classical
result from the same credential.

### Verifying with `vouch.verify`

`vouch.verify` (Python) and `Verifier.verify` (TypeScript) verify a proof set
directly. Pass the issuer's ML-DSA-44 key, or publish it in the issuer's DID
document. Then both the Ed25519 proof and the ML-DSA-44 proof must verify.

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

The verifier also refuses a downgrade. A credential with only a classical proof
is refused ("a post-quantum proof is required") in any of these cases:

- you supply an ML-DSA-44 key,
- you set `require_post_quantum=True`, or
- the issuer's DID document publishes an ML-DSA-44 key under `assertionMethod`.

The ML-DSA-44 key you supply is the credential issuer's. So it requires the
post-quantum proof on the credential itself.

A delegation grant (a signed hand-off of permission) needs its post-quantum
proof in any of these cases:

- the post-quantum profile is required,
- `requireSuites` names it, or
- the grant issuer's own ML-DSA-44 key is known: pinned, from
  `mldsa44_key_resolver=`, or from its DID document.

## Issuing post-quantum credentials

### Python

```bash
pip install vouch-protocol
```

The post-quantum library is bundled, so there's nothing else to install.

```python
import vouch
from vouch import generate_identity, Signer

keys = generate_identity("agent.example.com")
signer = Signer(private_key=keys.private_key_jwk, did=keys.did)
signed = signer.sign_post_quantum(
    action="submit_claim",
    target="claim:HC-001",
    resource="https://insurance.example.com/claims/HC-001",
)

# This signer holds no SLH-DSA key, so the credential carries two proofs:
# Ed25519 and ML-DSA-44. The verifier needs the ML-DSA-44 key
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
const signed = await signer.signPostQuantum({
  intent: {
    action: 'submit_claim',
    target: 'claim:HC-001',
    resource: 'https://insurance.example.com/claims/HC-001',
  },
});
// The signer makes its ML-DSA-44 key on first use. Give the verifier its public
// half with signer.publicKeyMLDSA44() (see the verification example above).
```

The example uses top-level `await`. Save it as a `.mts` file, or as a `.ts`
file in a package with `"type": "module"`.

### Go

Post-quantum signing is built into the sidecar (the small signing service
that runs next to your app). To use it:

1. Turn it on in the sidecar's policy file (`vouch-policy.json`) with
   `signing.hybrid`.
2. Start the sidecar with that policy.

```json
{
  "version": 1,
  "signing": { "hybrid": true }
}
```

```bash
vouch-sidecar --did <your DID> --policy vouch-policy.json
```

Your policy also needs the rules that let the sidecar sign, as `vouch onboard`
writes them. `vouch policy check` lists any problem in the file.

All `/sign` requests now produce credentials carrying the proof set.

A verifier needs the ML-DSA-44 key to check it:

- For a did:web identity, host the DID document that lists both keys
  (`vouch did-document --post-quantum` writes it).
- A did:key carries only the Ed25519 key. So a verifier is given the ML-DSA-44
  key directly (`mldsa44_public_key=` in Python, `mldsa44PublicKey` in
  TypeScript).
- Servers in Go need a function that fetches DID documents:
  `signer.WithGuardDIDDocumentFetcher(fetch)`. Python and TypeScript servers
  fetch them by themselves.

The sidecar signs with the two keys saved in your identity:

- If the identity is locked with a passphrase, the sidecar opens it with
  `VOUCH_KEY_PASSPHRASE`, or asks for the passphrase when you run it in a
  terminal.
- A cloud key (`kms:`) signs Ed25519 proofs only. So it can't be combined with
  `signing.hybrid`, and `/sign/hybrid` with a cloud key answers 409.
- `vouch init` creates both keys, the Ed25519 key and the ML-DSA-44 key, and
  saves them together. So the same pair signs on every start, and the `#key-2`
  you publish stays true.
- `vouch sidecar` and `vouch-sidecar-ts` only find and start the Go binary. So
  they read the same policy and use the same saved keys.

The sidecar doesn't add a post-quantum key to an older identity by itself. For
an identity made before the second key was saved:

1. Upgrade the package (`pip install -U vouch-protocol`).
2. Run `vouch init --domain <your domain> --add-post-quantum-key` (or
   `--did <your DID>` in place of `--domain`, for any identity). The command
   keeps your existing key and adds the new one.
3. Set `signing.hybrid`.

A policy can also require the proof set from callers with
`credential.requirePostQuantum`. Then a guard refuses a credential that carries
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
message differ. That's why the vectors are checked by verifying, never by
comparing signature bytes.

## Job cards, yeses and stops

An owner whose key has an ML-DSA-44 part signs a job card with two separate
proofs: the Ed25519 proof first, then the ML-DSA-44 proof. The card names
the owner's ML-DSA-44 key in `policy.job.mldsa44PublicKey`, under the
Ed25519 proof. The owner's yes to a waiting call and the owner's stop file
carry the same two proofs. `vouch job`, `job_card`, `sign_job_approval` and
`sign_job_stop` (and their names in the other languages) do this by
themselves. An owner with Ed25519 alone signs everything once, as before.

A guard checks both proofs, the second under the key the card names. A card
whose ML-DSA-44 proof is missing, made with another key, copied from
another card, forged, or put first is refused with `job_no_card`. A yes or a
stop like that counts for nothing.

The card names the key under its own Ed25519 proof, so without a pin that
key adds nothing beyond Ed25519: someone who could forge Ed25519 could name
a key of their own. Pin the owner's ML-DSA-44 key in each guard's
`trust.keys` (`mldsa44`); `vouch job` prints the pin line to copy. The pin
is then the key: a card that names another key is refused, and so is one
that lost both its ML-DSA-44 proof and the key name. With
`credential.requirePostQuantumJobCards` in a guard's policy, a job card
whose owner has no ML-DSA-44 key pinned in `trust.keys` is refused, so the
yeses and stops the guard counts are checked under the pinned key. It asks
nothing of the agent's own calls, which can stay Ed25519. (Do not use
`credential.requirePostQuantum` for this: it asks every call for both
proofs, the agent's included.) The JSON rules that check a card, a yes or a
stop on their own take `requirePostQuantum`: then one whose owner has no
pinned (or published) key is refused.

Every count, request id, yes and stop names the card by its digest, which
covers both proofs, so a changed or dropped proof is another card.

## Migration sequence

The proof set is the middle step in a three-phase move to post-quantum
signatures, in line with NIST CNSA 2.0:

1. **Current**: classical Ed25519 default, the post-quantum proof set OPTIONAL
2. **As CNSA 2.0 phase-in advances**: the proof set becomes RECOMMENDED for regulated sectors
3. **Long-term**: classical-only signatures reach end-of-life; the proof set or a pure-PQ proof REQUIRED

If you work in a regulated sector, adopt the proof set now for credentials
you must keep for a long time (multi-year audit trails). Classical-only is
still fine for short-lived credentials.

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

The proof set is ~20-60x slower for signing and ~5x bigger on the wire.

- For most agent workflows (one credential per minute or less), that's fine.
- For high-throughput inner loops (>100 credentials/second), consider
  classical-only, and rotate the underlying key more often.

## HTTP header size

A credential carrying the proof set is about 3 KB, and a delegation chain adds
the grants it carries.

- Send it in the `Vouch-Credential` header, as for any credential.
- A guard accepts a header up to the policy's `credential.maxBytes` (256 KiB by
  default).
- Many HTTP servers and proxies limit one header to 8 KiB or 16 KiB. Raise that
  limit on every server and proxy on the path, to fit the largest credential
  you accept.
- The guards read the credential from the header only, not from the request
  body.

## Common errors

- **`pip install vouch-protocol` has to build `pqcrypto` from source**: the
  package ships prebuilt wheels for mainstream platforms, so this only happens
  on an unusual one. Install a C compiler and the Python headers (on Ubuntu,
  `apt install build-essential python3-dev`), then try again.
- **Verifier reads only the first proof**: `proof` is an array under this
  profile. Go through every item and match on `cryptosuite`.
- **Verifier decodes every proof value as base58**: decode by the multibase
  prefix instead. `eddsa-jcs-2022` proof values start with `z` (base58btc) and
  `mldsa44-jcs-2024` and `slhdsa128-jcs-2024` proof values start with `u`
  (base64url-nopad).
- **"a proof uses an unsupported cryptosuite"**: the credential carries the
  earlier composite `hybrid-eddsa-mldsa44-jcs-2026` proof, or another suite no
  verifier accepts. Issue it again as a proof set.

## A post-quantum key from your own lookup

When your own key lookup (such as `mldsa44_key_resolver`) returns a post-quantum key for a signer, that signer's post-quantum proof becomes required. Nobody can strip it and pass on the Ed25519 proof alone. A key you pin in the policy counts the same way.
