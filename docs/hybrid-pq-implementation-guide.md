# Post-Quantum Profile: Implementation Guide

> Optional profile. Default deployments use `eddsa-jcs-2022`. Use the
> post-quantum profile when your deployment is regulated under NIST
> CNSA 2.0, U.S. NSM-10, CNSSP-15, or a similar mandate that requires
> quantum-resistant signatures, or when the credentials you issue today
> may be litigated decades into the future (insurance, capital markets,
> clinical trials, government contracts).

## What it is

The post-quantum profile of Vouch Protocol is a Data Integrity **proof set**.
The credential's `proof` is an array carrying two independent proofs:

| Cryptosuite | Algorithm | proofValue encoding |
|---|---|---|
| `eddsa-jcs-2022` | Ed25519 | base58btc multibase (`z`) |
| `mldsa44-jcs-2024` | ML-DSA-44 (FIPS 204) | base64url-nopad multibase (`u`) |

`mldsa44-jcs-2024` is the identifier from the W3C Quantum-Resistant
Cryptosuites work, and that specification is also where the base64url-nopad
proof value encoding comes from. The classical `eddsa-jcs-2022` suite is
specified separately and keeps base58btc.

Each proof is computed over the same unsecured document combined with its own
proof configuration, so each proof verifies on its own and a verifier that
understands one of the two cryptosuites can still check that proof. Both proofs
must verify for the credential to be accepted.

The earlier `mldsa44-jcs-2026` identifier still verifies and is never emitted. The earlier composite
`hybrid-eddsa-mldsa44-jcs-2026` proof, whose single `proofValue` concatenated
the two signatures, is refused by every verifier as of release 4.0 (a verifier
answers that the proof uses an unsupported cryptosuite). Issue those credentials again
as a proof set.

Binding both proofs to the same document is the property documented in
[PAD-040](./disclosures/PAD-040-hybrid-composite-signature-same-canonical-bytes.md):
an attacker cannot present a different serialization to one algorithm than to
the other.

## When to use it

It is on by default. `sign` and `delegate` add the ML-DSA-44 proof, and
verifiers expect it. Sign with Ed25519 alone (`post_quantum=False`) only for an
old verifier, a tiny device, or a key held in a cloud key service, and have the
verifier pass `require_post_quantum=False`. ML-DSA-65
(`mldsa65-jcs-2024`) is an option for rules that ask for a stronger key.

## Dependency setup

### Python

```bash
pip install vouch-protocol
```

ML-DSA key generation, signing and verification run on the Rust core inside
the wheel. There is nothing else to add.

### TypeScript

```bash
npm install @vouch-protocol-official/sdk
```

The SDK includes `@noble/post-quantum` (by Paul Miller, the same author as
`@noble/curves`), a pure-JavaScript ML-DSA-44 implementation
suitable for browser and Node.js.

### Go

The Go sidecar uses `github.com/cloudflare/circl/sign/mldsa/mldsa44`,
which is already a transitive dependency via
`github.com/cloudflare/circl`. No additional install is required.

## Issuing a post-quantum credential

### Python

```python
from vouch import Signer, generate_identity

keys = generate_identity("agent.example.com")
signer = Signer.from_keypair(keys)   # carries both keys

# sign makes both proofs by default.
credential = signer.sign(
  action="submit_clinical_finding",
  target="trial:NCT00000001",
  resource="https://fda-submissions.example.com/api/findings",
)

# credential["proof"] is an array of Data Integrity proofs over the same
# document: one "eddsa-jcs-2022" and one "mldsa44-jcs-2024", and one
# "slhdsa128-jcs-2024" too when the signer holds an SLH-DSA key.

# To check it, the verifier needs the ML-DSA-44 key as well as the Ed25519 key.
# A did:web DID lists it in its DID document; for a local check, pass it:
import vouch
ok, passport = vouch.verify(
  credential,
  public_key=keys.public_key_jwk,
  mldsa_public_key=signer.public_key_mldsa(),
)
```

### TypeScript

```typescript
import { AgentIdentity, verify } from '@vouch-protocol-official/sdk';

// A new identity holds both keys.
const agent = await AgentIdentity.create('agent.example.com');

const credential = await agent.signer.sign({
 intent: {
  action: 'submit_clinical_finding',
  target: 'trial:NCT00000001',
  resource: 'https://fda-submissions.example.com/api/findings',
 },
});

// A did:web DID lists the ML-DSA-44 key in its DID document. For a local check,
// pass it along with the Ed25519 key:
const result = await verify(credential, agent.signer.getPublicKeyJwk(), {
 mldsaPublicKey: agent.signer.publicKeyMLDSA(),
});
```

The example uses top-level `await`: save it as a `.mts` file, or as a `.ts` file
in a package with `"type": "module"`.

### Go

```go
import "github.com/vouch-protocol/vouch/go-sidecar/signer"

s, _ := signer.New(signer.Config{
  DID: "did:web:agent.example.com",
  Ed25519Seed: ed25519Seed, // 32-byte seed
})

cred, _ := s.SignPostQuantum(signer.SignOptions{
  Intent: map[string]any{
    "action": "submit_clinical_finding",
    "target": "trial:NCT00000001",
    "resource": "https://fda-submissions.example.com/api/findings",
  },
})
```

## The wire format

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

## What a verifier does

A receiving service iterates the `proof` array and matches on `cryptosuite`.

- **A verifier that understands `eddsa-jcs-2022` only** takes that proof out of
  the array and validates it on its own against the Ed25519 public key. This is
  the path for a service that has not deployed ML-DSA-44 verification yet.
- **A verifier that understands `mldsa44-jcs-2024` only** does the same with the
  ML-DSA-44 proof and the ML-DSA-44 public key. This is the path for a service
  operating under a mandate that calls for a quantum-resistant signature.
- **Vouch Protocol verification** validates both proofs and accepts the
  credential when both pass.

Decode each `proofValue` by its multibase prefix: `z` for base58btc on the
`eddsa-jcs-2022` proof, `u` for base64url-nopad on the `mldsa44-jcs-2024`
proof.

## DID Document for post-quantum agents

An agent issuing under the profile publishes both keys in its DID Document:

```json
{
 "@context": [
  "https://www.w3.org/ns/did/v1",
  "https://w3id.org/security/multikey/v1"
 ],
 "id": "did:web:agent.example.com",
 "verificationMethod": [
  {
   "id": "did:web:agent.example.com#key-1",
   "type": "Multikey",
   "controller": "did:web:agent.example.com",
   "publicKeyMultibase": "z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"
  },
  {
   "id": "did:web:agent.example.com#key-2",
   "type": "Multikey",
   "controller": "did:web:agent.example.com",
   "publicKeyMultibase": "z<...long base58btc string for ML-DSA-44, ~1.8 KB...>"
  }
 ],
 "authentication": ["did:web:agent.example.com#key-1", "did:web:agent.example.com#key-2"],
 "assertionMethod": ["did:web:agent.example.com#key-1", "did:web:agent.example.com#key-2"]
}
```

Multikey values are base58btc (`z`) for both keys. Each proof names its own
`verificationMethod`, so the Ed25519 proof points at `#key-1` and the ML-DSA-44
proof points at `#key-2`.

## Performance and size considerations

| Property | `eddsa-jcs-2022` alone | With the `mldsa44-jcs-2024` proof |
|---|---|---|
| Ed25519 signature size | 64 bytes | 64 bytes |
| ML-DSA-44 signature size | 0 | 2,420 bytes |
| ML-DSA-44 public key size | 0 | 1,312 bytes |
| Multikey-encoded public key | ~48 chars | ~1,800 chars (ML-DSA-44 entry) |
| Sign latency (Python, M2 Mac) | ~150 microseconds | ~3 milliseconds |
| Verify latency (Python, M2 Mac) | ~250 microseconds | ~5 milliseconds |
| Total credential size (typical) | ~700 bytes | ~3,200 bytes |

A credential carrying the proof set is about 3 KB, and a delegation chain adds
the grants it carries.

### How big a call is, and where it has to fit

| The call | About |
|---|---|
| Under one grant that names the agent's keys | 11 KB |
| Under two grants that name the agents' keys | 18 KB |
| Under a job card, by the agent the card is for | 13.5 KB |
| Under a job card, by a helper | 20.5 KB |
| Under a job card, by a helper's helper | 27.4 KB |
| Under a job card, with one signature by choice | 8.2 KB |

**Over MCP there is nothing to do.** The credential travels in the message
(`_meta`), so no header limit applies.

**Over HTTP the credential travels in one header, `Vouch-Credential`, or in the
JSON body.** The guard accepts up to the policy's `credential.maxBytes` (256 KiB
by default). Many servers stop a header at 8 or 16 KB, and then the call never
reaches the guard. Even a call with one signature under a job card is past
nginx's 8 KB.

**The easiest way is the body.** No header limit applies there. For a POST, PUT,
PATCH or DELETE with a JSON body, put the credential in the member
`vouchProtocol`, and sign the body as a dict:

```python
url, body = "https://api.example/charge", {"amount": 5}
credential = agent.sign(
    action="charge", target="shop", resource=http_resource("POST", url, body)
)
requests.post(url, json={**body, "vouchProtocol": {"credential": credential}})
```

A live pass goes beside it as `livePass`, and a session proof as `sessionProof`.
Send all of them in the body or all of them in headers: a request that uses both
places is refused. The whole body counts toward `credential.maxBytes`. The
HTTP guard of every language reads both places.

That holds where the signature covers the body, as it does unless you say
otherwise. On a route with `resource=` or `bind_body=False` it does not, so the
guard does not look in the body, and only the headers count. The answer says so
(`looked_in_body` is False): use nothing from `vouchProtocol` there. Write
`body_credential=True` to take a credential from the body there too. The guard
then refuses a body it cannot read whole as JSON.

**For a GET, or a body that is no JSON, use the header.** Then raise the limit
on every server and proxy on the way:

| Server | Limit when you change nothing | What to set |
|---|---|---|
| nginx | 8 KB for one header | `large_client_header_buffers 4 64k;` |
| Apache httpd | 8190 bytes for one header | `LimitRequestFieldSize 65536` |
| Node.js | 16 KB for all headers together | `node --max-http-header-size=65536 server.js` |
| AWS Application Load Balancer | 16 KB for one header | It cannot be raised |

Where you cannot raise the limit, make the call smaller:

- Give the agent its grant straight from the root. One grant is about 11 KB,
  which fits in 16 KB.
- Or give the grants to the agents' DIDs alone and pin each agent's key in the
  policy with `vouch trust --mldsa-key DID=KEY`. A call under two grants is then
  about 14.6 KB. It fits in a 16 KB header, but not where all headers together
  must fit in 16 KB with much else beside it.

### Behind Hasura

Hasura asks your webhook whether a request may run. It sends the webhook the
client's headers, and in POST mode also the query and its variables. It passes
on nothing else from the body: its engine drops `extensions`, and refuses a
variable that the query does not use. So with Hasura the credential stays in the
header.

Hasura itself takes 1 MB of headers together. What is in front of it and behind
it may take less:

- **In front of Hasura** (nginx, a load balancer): raise the header limit as in
  the table above.
- **Behind Hasura** (your webhook): set `HASURA_GRAPHQL_AUTH_HOOK_MODE=POST`.
  Hasura then sends the client's headers inside a JSON body, so the webhook
  server's own header limit does not matter. The app from
  `create_webhook_app` reads both modes. With `GET`, raise the limit of the
  webhook's server: for gunicorn that is `--limit-request-field_size 65536`.
- **Hasura's own limit** is `HASURA_GRAPHQL_MAX_TOTAL_HEADER_LENGTH`, in bytes.

See Hasura's pages on
[webhook mode](https://hasura.io/docs/2.0/auth/authentication/webhook/) and
[server settings](https://hasura.io/docs/2.0/deployment/graphql-engine-flags/reference/).

## Migration path

| Phase | Issuer | Verifier |
|---|---|---|
| Today | Ed25519 only (`eddsa-jcs-2022`), the proof set optional | Validates the `eddsa-jcs-2022` proof, or both proofs |
| As CNSA 2.0 phases in | The proof set recommended for regulated sectors | Validates both proofs by default in regulated sectors |
| As classical signatures reach end-of-life | The proof set, or an ML-DSA-44 proof alone | Validates the `mldsa44-jcs-2024` proof |

A credential issued today under the profile remains verifiable through every
phase of this migration without re-issuance.

## SLH-DSA as a second post-quantum proof

ML-DSA-44 rests on a lattice problem. SLH-DSA rests on SHA-256 alone. If you
want a proof that does not depend on lattices, add the `slhdsa128-jcs-2024`
proof. It is the SLH-DSA-SHA2-128s parameter set of FIPS 205, the one the W3C
Quantum-Resistant Cryptosuites draft names for this cryptosuite.

A proof set is exactly one `eddsa-jcs-2022` proof and one proof of each
post-quantum suite it carries: the ML-DSA-44 proof, the SLH-DSA proof, or
both. Every proof in the set must verify, and the Ed25519 proof is always
there.

| | SLH-DSA-SHA2-128s |
|---|---|
| Cryptosuite | `slhdsa128-jcs-2024` |
| Public key | 32 bytes, in the `#key-3` slot |
| Multikey | base64url with a leading `u`, multicodec `0x1220` |
| Signature | 7,856 bytes, proofValue in base64url-nopad multibase (`u`) |

Add the key to a saved identity and publish it:

```bash
vouch init --domain agent.example.com --add-post-quantum-key --slh-dsa
vouch did-document --did did:web:agent.example.com
```

A signer that holds the key adds the third proof on its own. To choose the
post-quantum proofs by name, pass `post_quantum_suites=` to `sign_post_quantum` in Python,
`postQuantumSuites` to `signPostQuantum` in TypeScript, or `PostQuantumSuites` in
Go's `SignOptions`.

A verifier finds the key in the issuer's DID document, or takes it from the
caller (`slhdsa128_public_key=`, `slhdsa128PublicKey`,
`WithSLHDSA128PublicKey`). When the DID document publishes an SLH-DSA key for
assertions, or the caller hands one over, the SLH-DSA proof is required, so it
cannot be stripped from a credential.

A verifier can also name the suites every credential must carry, with
`credential.requireSuites` in `vouch-policy.json`:

```json
{
  "version": 1,
  "credential": { "requireSuites": ["eddsa-jcs-2022", "mldsa44-jcs-2024"] }
}
```

A credential whose proofs lack one of the named suites is refused with "the
credential's proofs do not include a required cryptosuite". Leave the setting
out and nothing changes.

A policy can pin an issuer's post-quantum keys next to its Ed25519 key, in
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

A pinned post-quantum key checks that suite's proof, and the issuer's
credentials, and every grant it issues, must then carry it. The Ed25519
Multikey starts with `z` (base58btc). The ML-DSA and SLH-DSA Multikeys start
with `u` (base64url). Without a policy,
hand the verifier the key (`slhdsa128_public_key=` in Python,
`slhdsa128PublicKey` in TypeScript, `WithSLHDSA128PublicKey` in Go) or answer
it from your own lookup (`slhdsa128_key_resolver=`, `slhdsa128KeyResolver`,
`WithSLHDSA128KeyResolver`). A key your lookup answers for a DID counts the
same as a pinned key: that DID's credentials and grants must carry its proof,
so it cannot be stripped off. A lookup that answers nothing for a DID
requires nothing of it.

`requireSuites` holds for every grant in a delegation chain as well as for
the credential. A status list decides revocation for a verifier that
requires post-quantum proofs only when it carries the ML-DSA-44 proof too.

SLH-DSA runs on the Rust core in every SDK. Robot credentials, fleet chains
and status lists carry the Ed25519 and ML-DSA-44 pair.

## Cross-implementation interop

The cross-implementation vectors:

- [`test-vectors/proof-set/vector.json`](../test-vectors/proof-set/vector.json):
  proof sets of `eddsa-jcs-2022` and `mldsa44-jcs-2024`, with the expected
  answer for each case.
- [`test-vectors/proof-set/all-suites.json`](../test-vectors/proof-set/all-suites.json):
  a credential that carries all three proofs, and what a verifier answers
  when a key or a proof is missing.
- [`test-vectors/proof-set/issuer.json`](../test-vectors/proof-set/issuer.json):
  who a proof speaks for. The credential's issuer is a DID, and every proof
  of a set is for `assertionMethod` and names a key of that issuer, in the
  full check and in the proof-set checks of every SDK.
- [`test-vectors/slhdsa128-jcs-2024/vector.json`](../test-vectors/slhdsa128-jcs-2024/vector.json):
  SLH-DSA keys, signatures (valid, tampered, wrong key, truncated), Multikeys
  and credentials, plus the W3C draft's own test vector.
- [`test-vectors/require-suites/vector.json`](../test-vectors/require-suites/vector.json):
  the `requireSuites` setting.
- [`test-vectors/hybrid-eddsa-mldsa44/vector.json`](../test-vectors/hybrid-eddsa-mldsa44/vector.json):
  a refusal vector. It holds a credential with the earlier composite proof,
  both signatures valid, and a conforming implementation MUST refuse it.

A conforming Python, TypeScript, Go or Rust implementation gives the expected
answer for every case. ML-DSA-44 and SLH-DSA signing use fresh randomness, so
the vectors are checked by verifying, never by comparing signature bytes.

## References

- [PAD-040: Hybrid Composite Signature Bound to Same Canonical Bytes](./disclosures/PAD-040-hybrid-composite-signature-same-canonical-bytes.md)
- [PAD-041: Algorithm-Agnostic Verification Method Resolution](./disclosures/PAD-041-multikey-algorithm-agnostic-verification.md)
- [PAD-033: ZK PQ Signature Compression](./disclosures/PAD-033-zk-pq-signature-compression.md)
- [PAD-035: Async Chunked Edge PQ Signatures](./disclosures/PAD-035-async-chunked-edge-pq-signatures.md)
- [Specification §13: Crypto-Agility and Quantum-Safe Profile](./specs/w3c-cg-report.md#13-crypto-agility-and-quantum-safe-profile)
- [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
- [FIPS 205: Stateless Hash-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/205/final)
- [W3C Quantum-Resistant Cryptosuites (editor's draft)](https://w3c.github.io/vc-di-quantum-resistant/)
- [NIST CNSA 2.0 announcement](https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/3608111/)
- [U.S. National Security Memorandum 10 (NSM-10)](https://www.whitehouse.gov/briefing-room/statements-releases/2022/05/04/national-security-memorandum-on-promoting-united-states-leadership-in-quantum-computing-while-mitigating-risks-to-vulnerable-cryptographic-systems/)
