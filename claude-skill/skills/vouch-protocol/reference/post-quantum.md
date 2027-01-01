# Post-Quantum Reference

Tool calls, grants, job cards and robot credentials are signed twice by default
(new in 5.0.0): once with today's signature (Ed25519) and once with a signature
built to survive quantum computers (ML-DSA-44). `sign` and `delegate` add both, and verifiers expect
both. Pass `post_quantum=False` to sign with Ed25519 alone, and
`require_post_quantum=False` to accept that.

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

What it costs: about 3.5 KB extra per credential, about 0.5 ms extra signing
time and about 5 ms extra checking time on a laptop.

## Cryptosuite identifiers

A cryptosuite is a named recipe for signing. These are the ones Vouch Protocol uses.
ML-DSA-87 (`mldsa87-jcs-2024`) is built but refused until the W3C draft defines it.
Pick the ML-DSA level when you make the identity
(`vouch init --post-quantum-suite mldsa65-jcs-2024`). One key slot holds one
ML-DSA key, and a proof whose level differs from its key is refused.

| Cryptosuite | Algorithm | proofValue encoding |
|---|---|---|
| `eddsa-jcs-2022` | Ed25519 | base58btc multibase (`z`) |
| `mldsa44-jcs-2024` | ML-DSA-44 (FIPS 204), the default | base64url-nopad multibase (`u`) |
| `mldsa65-jcs-2024` | ML-DSA-65 (FIPS 204), an option | base64url-nopad multibase (`u`) |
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
            "publicKeyMultibase": "u..."
        }
    ],
    "assertionMethod": [
        "did:web:agent.example.com#key-1",
        "did:web:agent.example.com#key-2"
    ]
}
```

- The Ed25519 key is written as a JsonWebKey2020 method with its JWK.
- The ML-DSA-44 key is written as a Multikey in base64url, starting with `u`,
  as the W3C draft writes it. It carries the registered multicodec
  `mldsa-44-pub` (`0x1210`; ML-DSA-65 is `0x1211`). A key starting with `z` is
  refused, so identities saved before 5.0 must be made again.
  `vouch init` says so and prints the command:
  `vouch init --replace-old-identity`. It keeps the old file with
  `.before-5.0` added to its name.
- The SDKs sign the Ed25519 proof as `#key-1` and the ML-DSA-44 proof as
  `#key-2`. A did:key names the Ed25519 key by its key value instead,
  `did:key:z6Mk...#z6Mk...`.
- The Vouch Protocol `multikey` modules handle encoding and decoding.

The first letter tells you how to read a value: Ed25519 keys and proof values
start with `z`, and ML-DSA and SLH-DSA keys and proof values start with `u`.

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
vouch did-document --did did:web:agent.example.com
```

1. The first command keeps your existing keys and adds the SLH-DSA key. It
   also adds the ML-DSA-44 key, if the identity had none. The key file that
   `VOUCH_KEY` and the sidecar's `--key` read then carries all three keys.
2. The second command prints the DID document with `#key-2` and `#key-3`
   listed for assertions.

`sign` makes the Ed25519 proof and the ML-DSA-44 proof by default. A
signer that holds an SLH-DSA key adds the third proof, SLH-DSA, by itself. You can also
choose the post-quantum proofs by name with `post_quantum_suites=`:

```python
signed = signer.sign_post_quantum(action="read", target="files", resource="https://files.example/x")
# proofs: eddsa-jcs-2022, mldsa44-jcs-2024, slhdsa128-jcs-2024

signed = signer.sign_post_quantum(
    action="read", target="files", resource="https://files.example/x",
    post_quantum_suites=["slhdsa128-jcs-2024"],
)
# proofs: eddsa-jcs-2022, slhdsa128-jcs-2024
```

With an `AgentIdentity`, the short way is one call. `agent.add_post_quantum_key()` adds
a post-quantum key to an identity that has none, saves it where the identity is
saved and keeps the DID. A new `AgentIdentity` holds its ML-DSA-44 key from the start.

```python
agent = AgentIdentity()
agent.add_post_quantum_key("slhdsa128-jcs-2024")
signed = agent.sign_post_quantum(action="read", target="files", resource="https://files.example/x")
ok, passport = agent.verify(signed, require_post_quantum=True)
```

`AgentIdentity.from_backend(did, public_key, sign)` is an identity whose Ed25519 key stays
in a cloud key service or a hardware key. Each credential is checked against
`public_key` before it is handed out. New in 5.0.0: `add_post_quantum_key`,
`sign_post_quantum` and `from_backend` on an `AgentIdentity`.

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
- Leave the setting out and the default holds: both signatures are expected.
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
        "mldsa": "u...",
        "slhdsa128": "u..."
      }
    }
  }
}
```

- A pinned post-quantum key checks that suite's proof. The issuer's
  credentials, and every grant it issues, must then carry that proof.
- ML-DSA and SLH-DSA Multikeys start with `u`. The Ed25519 one starts with `z`.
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

- **Ed25519 and the post-quantum proofs.** The default, for `sign`, `delegate`
  and `sign_status_list`.
- **Ed25519 alone.** For a signer with no post-quantum key, or a key held in a
  cloud key service. Pass `post_quantum=False`, and have verifiers set
  `require_post_quantum=False`.

A verifier refuses a grant or a list when a post-quantum proof is missing that
the issuer's known keys call for, and when there is one whose key it does not
know. The guard's log line says which of the two it was.

## What a verifier does

A verifier checks the proofs it understands:

| Verifier | Behavior |
|---|---|
| Understands `eddsa-jcs-2022` only | Picks that proof out of the array and validates it on its own |
| Understands `mldsa44-jcs-2024` only | Picks that proof out of the array and validates it on its own |
| Vouch Protocol verification | Validates both proofs, accepts the credential when both pass, and by default refuses one with only the Ed25519 proof |

Verifiers go through the `proof` array and match on `cryptosuite`. So a
verifier that doesn't support ML-DSA-44 yet still gets a useful classical
result from the same credential.

### Verifying with `vouch.verify`

`vouch.verify` (Python) and `Verifier.verify` (TypeScript) verify a proof set
directly. Pass the issuer's ML-DSA-44 key, or publish it in the issuer's DID
document. Then both the Ed25519 proof and the ML-DSA-44 proof must verify.

```python
import vouch

ok, passport = vouch.verify(signed, mldsa_public_key=mldsa_pub)
```

```ts
// Ed25519 key, clock skew in seconds, then the ML-DSA-44 key in the options.
const result = await Verifier.verify(signed, edPublicKey, 30, { mldsaPublicKey: mldsaPub });
```

Without an ML-DSA-44 key, and with none in the issuer's DID document, the
answer is not valid ("no ML-DSA-44 key to check the post-quantum proof with").
`vouch.verify` in Python gives that answer too, as a refusal you can read.
`Verifier.verify` raises `MissingMLDSAKeyError` there, which says which key
to supply.

An ML-DSA signature of one size cannot be checked with a key of the other.
The reason says so, for example "the ML-DSA proof is ML-DSA-65 and the
issuer's ML-DSA key is ML-DSA-44".

The verifier also refuses a downgrade. A credential with only a classical proof
is refused ("a post-quantum proof is required") by default. It is refused even
with `require_post_quantum=False` in any of these cases:

- you supply an ML-DSA-44 key,
- the issuer's DID document publishes an ML-DSA-44 key under `assertionMethod`.

The ML-DSA-44 key you supply is the credential issuer's. So it requires the
post-quantum proof on the credential itself.

A delegation grant (a signed hand-off of permission) needs its post-quantum
proof in any of these cases:

- the verifier keeps the default (`require_post_quantum` true),
- `requireSuites` names it, or
- the grant issuer's own ML-DSA-44 key is known: pinned, from
  `mldsa_key_resolver=`, or from its DID document.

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
signer = Signer.from_keypair(keys)   # carries both keys
signed = signer.sign(
    action="submit_claim",
    target="claim:HC-001",
    resource="https://insurance.example.com/claims/HC-001",
)

# This signer holds no SLH-DSA key, so the credential carries two proofs:
# Ed25519 and ML-DSA-44. The verifier needs the ML-DSA-44 key
# too. A did:web DID lists it in its DID document (`vouch did-document`
# writes it). For a local check, pass it:
ok, passport = vouch.verify(
    signed,
    public_key=keys.public_key_jwk,
    mldsa_public_key=signer.public_key_mldsa(),
)
```

### TypeScript

```bash
npm install @vouch-protocol-official/sdk
```

```ts
import { AgentIdentity } from '@vouch-protocol-official/sdk';

// A new identity holds both keys.
const agent = await AgentIdentity.create('agent.example.com');
const signed = await agent.signer.sign({
  intent: {
    action: 'submit_claim',
    target: 'claim:HC-001',
    resource: 'https://insurance.example.com/claims/HC-001',
  },
});
// Give the verifier the ML-DSA public key with agent.signer.publicKeyMLDSA()
// (see the verification example above).
```

The example uses top-level `await`. Save it as a `.mts` file, or as a `.ts`
file in a package with `"type": "module"`.

### Go

Post-quantum signing is built into the sidecar (the small signing service
that runs next to your app), and it is on by default. All `/sign` requests
produce credentials carrying both proofs.

```bash
vouch-sidecar --did <your DID> --policy vouch-policy.json
```

Your policy needs the rules that let the sidecar sign, as `vouch onboard`
writes them. `vouch policy check` lists any problem in the file. For Ed25519
alone, set `"signing": {"hybrid": false}`.

A verifier needs the ML-DSA-44 key to check it:

- For a did:web identity, host the DID document that lists both keys
  (`vouch did-document` writes it).
- A did:key carries only the Ed25519 key. So a verifier is given the ML-DSA-44
  key directly (`mldsa_public_key=` in Python, `mldsaPublicKey` in
  TypeScript).
- Servers in Go need a function that fetches DID documents:
  `signer.WithGuardDIDDocumentFetcher(fetch)`. Python and TypeScript servers
  fetch them by themselves.

The sidecar signs with the two keys saved in your identity:

- If the identity is locked with a passphrase, the sidecar opens it with
  `VOUCH_KEY_PASSPHRASE`, or asks for the passphrase when you run it in a
  terminal.
- A cloud key (`kms:`) signs Ed25519 proofs only. So it needs
  `"signing": {"hybrid": false}`, and `/sign/hybrid` with a cloud key answers 409.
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
3. Start the sidecar. It signs both proofs.

A guard requires both proofs from callers by default. Set
`"credential": {"requirePostQuantum": false}` to accept Ed25519 alone. `credential.requireSuites` names the exact suites a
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

Job cards, yeses and stops carry both signatures by default, two separate
proofs: the Ed25519 proof first, then the ML-DSA proof. The card names
the owner's ML-DSA key in `policy.job.mldsaPublicKey`, under the
Ed25519 proof. `vouch job`, `job_card`, `sign_job_approval` and
`sign_job_stop` (and their names in the other languages) do this by
themselves. An owner with an Ed25519 key alone signs everything once, and a
guard takes that only when it opts out.

A guard checks them with the owner's pinned keys, so put both keys in
`trust.keys`:

```json
"trust": {"keys": {"did:key:z6Mk...": {"ed25519": "z6Mk...", "mldsa": "u..."}}}
```

`vouch job` prints the pin line to copy. The pin is the key: a card that
names another key is refused with `job_no_card`, and so is a card that lost
a proof. A yes or a stop like that counts for nothing. The key a card names
for itself counts only when the guard opts out with
`"credential": {"requirePostQuantum": false}`.
The JSON rules that check a card, a yes or a stop on their own take
`requirePostQuantum` too.

### Helper calls

Helper calls carry both signatures. `helper` (the same name in TypeScript)
gives a new helper both keys, and its grant names them. `sign_call`
(TypeScript `signCall`) signs with both. The job card names the lead's keys
in the same way when it is made for the agent itself, `to=agent`, or for the
line `vouch whoami --keys` prints.

The only setup is the owner's pin, with both keys, as above. A guard reads
every other key from the card and from the grants under it.

A helper made with 5.0.0, or a card for a DID alone, names no second key. Under
a card whose owner is pinned with both keys, a guard then checks that agent's
Ed25519 signature, and the log and the answer (`one_signature`, `oneSignature`
in TypeScript) name the agent. Make the helper or the card again, or pin the
agent's ML-DSA key, and both signatures are checked. When the owner is not
pinned this way, the guard refuses the call, and its log says which key to add.
A key that a card, a grant or the policy names always needs its signature.

A key that a grant does name always needs its signature, also when the card
above it names none. An agent with a `did:web` or `did:webvh` name publishes
its keys in a DID document: when your server cannot get that document, the call
is refused, unless you pin both of the agent's keys. An answer that is not the
agent's own document is always refused, also when both keys are pinned. A
`did:webvh` log that fails its checks, or that says the DID is deactivated, is
refused in the same way.

An owner who wants one signature for every call says so in the policy, with
`"credential": {"requirePostQuantum": false}`. The card is then made for the
agent's DID alone, and `helper` and `sign_call` get `post_quantum=False`
(TypeScript `postQuantum: false`). The log says each time that such a call has
one signature.

`requirePostQuantumJobCards` is for a guard that turns
`requirePostQuantum` off and still wants card owners pinned.

### The guard log says which key to pin

A call can fail because your policy has no ML-DSA key for a `did:key` it
trusts: the caller, or the owner of the card. The guard's log line then says
so and shows the `trust.keys` entry to add. The caller is not told.

### Records: two signatures, by default

These records carry two separate signatures, Ed25519 and ML-DSA, and a check
needs both: audit exports, heads and human oversight records, outcome records,
log tree heads, budgets, reputation records, capability grants, announced
intents, executions and vetoes, decision records, inference provenance, code
attribution, authority states, tool descriptors, conformance receipts,
integration answers, Amnesia attestations and the record beside a signed
picture (its `.vouch` file). This is in every language.

```python
from vouch import Signer, generate_identity
from vouch.accountability.audit_trail import AuditTrail, signed_export, verify_export

signer = Signer.from_keypair(generate_identity(domain="agent.example.com"))
trail = AuditTrail()
trail.append("read", actor=signer.get_did(), resource="customers/7", decision="allow")

export = signed_export(trail, signer)
ok, reasons = verify_export(export, signer)
print(ok)  # True

# Someone else has only the two public keys. "vouch whoami" prints both.
ed_key, ml_key = signer.get_public_key_multikey(), signer.public_key_mldsa_multikey()
print(verify_export(export, ed_key, mldsa_public_key=ml_key)[0])  # True
```

In Python, a check takes the signer, its identity or its DID document in place
of a key, and reads both keys from it. A `did:key` name and a bare Ed25519 key
hold no ML-DSA key, so give that key too.

- **Your signer has no ML-DSA key?** Signing stops and says so. Add one with
  `vouch init --add-post-quantum-key`, or sign with `post_quantum=False`. A
  signer whose key is held elsewhere, such as in a cloud key service, signs with
  `post_quantum=False`.
- **The record was made with an older version?** It has one signature, so the check says
  `post_quantum_required`. Read it with `require_post_quantum=False`. That
  checks the Ed25519 signature alone. On the command line it is
  `vouch history --no-require-post-quantum`,
  `vouch attribute verify --no-require-post-quantum`,
  `vouch media verify PICTURE --no-require-post-quantum`, and for a vitals service
  `vouch vitals --no-require-post-quantum-states` (for the states it takes) and
  `vouch vitals --no-require-post-quantum-logs` (for its own job logs).
- **The check says `mldsa_key_missing`?** The record has two signatures and you
  gave one key. The signer prints the other with `vouch whoami --mldsa-key`.

An ML-DSA key that only the record names never counts. If a key lookup fails,
the record is refused.

Every language signs and checks this way (new in 5.1.0, npm SDK 6.1.0). The
setting has each language's own spelling:

| Language | Give the second key | Read a record with one signature | Sign with one |
|---|---|---|---|
| Python | `mldsa_public_key=` | `require_post_quantum=False` | `post_quantum=False` |
| TypeScript | `mldsaPublicKey` | `requirePostQuantum: false` | `postQuantum: false` |
| Go | `signer.RecordChecking{MLDSAPublicKey: key}` | `signer.RecordChecking{RequirePostQuantum: signer.Bool(false)}` | `signer.RecordSigning{PostQuantum: signer.Bool(false)}` |
| Rust | `SecondSignature::with_key(key)` | `SecondSignature::ed25519_alone()` | `OneSignature(&signer)` |
| C++ | `mldsa_public_key` | `require_post_quantum = false` | `post_quantum = false` |
| .NET | `mldsaPublicKey` | `requirePostQuantum: false` | `postQuantum: false` |
| Java | `new RecordChecking().mldsaPublicKey(key)` | `new RecordChecking().requirePostQuantum(false)` | `false` for `postQuantum` |
| Swift | `mldsaPublicKey` | `requirePostQuantum: false` | `postQuantum: false` |

Functions that take JSON use `mldsaSecretKey` and `mldsaPublicKey` to sign,
`mldsaPublicKey` to check, and `"postQuantum": false` or
`"requirePostQuantum": false` to choose one.

### The job logs of a vitals service

A vitals service that counts job cards (`vouch vitals --counter`) keeps signed
logs of frozen agents, paused agents and each job's family. The top of each log
carries both signatures and covers every line. Logs made with an older version
have one. Start the service once with `--no-require-post-quantum-logs`: it reads
them and signs them again with both. If the service's key has no ML-DSA key
beside it, run `vouch init --add-post-quantum-key`, or start it with
`--no-post-quantum-logs`.

### What stays Ed25519

Count answers, live passes, vitals answers and sidecar heartbeats
stay Ed25519. They last seconds and are checked within seconds.
Post-quantum signatures protect records that must stay trustworthy for
years.

The entries of a did:webvh log carry one signature too. The did:webvh standard
allows nothing else there, so other tools would refuse a log with a second one.
The [v1.0 spec](https://identity.foundation/didwebvh/v1.0/) says the
allowed cryptosuites for log entries are "exactly `eddsa-jcs-2022`", and
that any other "MUST cause the entry to be rejected". The DID document inside the log can still list your ML-DSA
key, and your credentials are then checked with both. To protect the log itself,
announce your next keys ahead of time as hashes (`nextKeyHashes`): then a broken
key alone can't add an entry. Vouch Protocol checks this.

### The vitals counter

The vitals counter takes the owners' pins:
`VitalsCounter(..., owner_keys={did: {"ed25519": ..., "mldsa": ...}})`, or
`vouch vitals --counter --mldsa-key DID=KEY` (`vouch whoami --mldsa-key`
prints the key). Calls under a card are counted only for an owner pinned
this way, and the counter warns at start-up about an owner with no ML-DSA
pin. With a pin, the owner's card,
reads and family codes are checked with both keys.

Every count, request id, yes and stop names the card by its digest, which
covers both proofs, so a changed or dropped proof is another card.

## Migration sequence

From 5.0.0 the proof set is the default in Vouch Protocol, in line with NIST
CNSA 2.0:

1. **Now (the default)**: both proofs, Ed25519 and ML-DSA. Ed25519 alone is an
   opt-out, for old signers and cloud-held keys.
2. **Long-term**: classical-only signatures reach end-of-life.

A CNSA 2.0 rule that names ML-DSA-87 has to wait for the W3C draft to define it.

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

| Operation | Ed25519 only | Ed25519 and ML-DSA-44 |
|---|---|---|
| Sign | ~0.3 ms | ~0.8 ms |
| Verify | ~0.6 ms | ~5 ms |
| Credential size | ~1 KB | ~4.5 KB |

Measured on a laptop with the Python SDK. Where size matters more than
quantum safety, sign with `post_quantum=False`.

## HTTP header size

A credential carrying the proof set is about 4.5 KB, and a delegation chain adds
the grants it carries.

- Send it in the `Vouch-Credential` header, as for any credential.
- A call under a job card is about 13.5 KB, a helper's 20.5 KB and its
  helper's 27.4 KB. With one signature the first is still 8.2 KB.
- A guard accepts a header up to the policy's `credential.maxBytes` (256 KiB by
  default).
- Many HTTP servers and proxies limit one header to 8 KiB or 16 KiB. Raise that
  limit on every server and proxy on the path, to fit the largest credential
  you accept.
- Or send it in a JSON body, where no header limit applies: put it in
  `vouchProtocol.credential`, and give `http_resource` the body as a dict (new
  in 5.1.0). A GET, or a body that is no JSON, needs the header. So does a route
  with `resource=` or `bind_body=False`, unless it has `body_credential=True`.

## Common errors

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

When your own key lookup (such as `mldsa_key_resolver`) returns a post-quantum key for a signer, that signer's post-quantum proof becomes required. Nobody can strip it and pass on the Ed25519 proof alone. A key you pin in the policy counts the same way.
