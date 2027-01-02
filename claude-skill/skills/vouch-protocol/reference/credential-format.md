# Credential Format Reference

This page shows what a signed Vouch Protocol credential looks like, field by field. Use it when you need to read, build or debug one by hand.

A Vouch Protocol credential is a Verifiable Credential 2.0 JSON document with a Data Integrity proof next to it (a `proof` object holding the signature). It's plain, readable JSON. Nothing is wrapped or encoded out of sight.

## Anatomy of a signed Vouch Protocol credential

```json
{
    "@context": [
        "https://www.w3.org/ns/credentials/v2",
        "https://vouch-protocol.com/contexts/v1"
    ],
    "id": "urn:uuid:c87d3e92-...",
    "type": ["VerifiableCredential", "VouchCredential"],
    "issuer": "did:web:agent.example.com",
    "validFrom": "2026-05-13T10:00:00Z",
    "validUntil": "2026-05-13T10:05:00Z",
    "credentialSubject": {
        "id": "did:web:agent.example.com",
        "vouchVersion": "1.0",
        "intent": {
            "action": "submit_claim",
            "target": "claim:HC-001",
            "resource": "https://insurance.example.com/claims/HC-001"
        },
        "reputationScore": 85,
        "delegationChain": []
    },
    "credentialStatus": {
        "id": "https://issuer.example/status/1#42",
        "type": "BitstringStatusListEntry",
        "statusPurpose": "revocation",
        "statusListIndex": "42",
        "statusListCredential": "https://issuer.example/status/1"
    },
    "proof": {
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://vouch-protocol.com/contexts/v1"
        ],
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "verificationMethod": "did:web:agent.example.com#key-1",
        "proofPurpose": "assertionMethod",
        "created": "2026-05-13T10:00:00Z",
        "proofValue": "z3NkR..."
    }
}
```

## Field-by-field

| Field | Source | Notes |
|---|---|---|
| `@context` | VC 2.0 | First URI MUST be the VC 2.0 context. The Vouch Protocol context follows. |
| `id` | Vouch | UUID URN, new for each credential. |
| `type` | VC 2.0 + Vouch | `VerifiableCredential` first, then `VouchCredential` or `LivePass`. |
| `issuer` | Vouch | The agent's DID (or a list of vitals service DIDs for LivePass). |
| `validFrom` / `validUntil` | VC 2.0 | ISO 8601 UTC. Default validity 300 seconds. |
| `credentialSubject.id` | VC 2.0 | The agent's DID (same as `issuer` when the agent states its own intent). |
| `credentialSubject.vouchVersion` | Vouch | Protocol version, "1.0" today. A verifier refuses a credential without it, or with a version it doesn't support. |
| `credentialSubject.intent` | Vouch | REQUIRED. `action`, `target`, `resource` are all required. `resource` is a non-empty string. |
| `credentialSubject.reputationScore` | Vouch | Optional, [0, 100]. |
| `credentialSubject.delegationChain` | Vouch | Optional. An ordered list of delegation links, root first, one per grant in the grant chain the credential was signed under. |
| `credentialSubject.parentGrantDigest` | Vouch | Optional, on a sub-grant (a grant whose intent names a `delegatee`). It's the digest of its direct parent grant: `"u"` plus the base64url (no padding) of `0x12 0x20` and the SHA-256 of the JCS form of that grant, proof included. Compared as an exact string. A credential carries this or a non-empty `delegationChain`, never both. A value that isn't a string is refused as `malformed_delegation`. |
| `credentialStatus` | VC + BitstringStatusList | Optional, for revoking one credential. Verifiers check it by default. |
| `proof` | Data Integrity | The object next to the credential that holds the signature. |

## Lifetime and how a credential travels

A credential's lifetime is a whole number of seconds above zero. The default is 300. Signing refuses zero, a negative number, or a fraction.

A guard (the check on the receiving side) accepts a credential whose lifetime is at most one hour by default. The cap is `credential.maxLifetime` in `vouch-policy.json`, and it can never be more than 12 hours.

A guard ties the credential to the exact call it protects. The action, the target and the resource are always compared exactly. Each credential it accepts is remembered and works once.

Over HTTP, the credential travels in the `Vouch-Credential` header, and a live pass in `Vouch-Live-Pass`. A request with a JSON body can carry both in the body instead, in the member `vouchProtocol` (new in 5.1.0).

## The `intent` field

Required. It ties the credential to one action on one resource:

```json
{
    "action": "submit_claim",
    "target": "claim:HC-001",
    "resource": "https://insurance.example.com/claims/HC-001"
}
```

- `action`: what the agent is doing (a verb, lowercase, snake_case by convention)
- `target`: what the agent is acting on (an identifier within the resource)
- `resource`: a non-empty string naming what is acted on: a URL, or a relative name such as `reports/q3.txt`

The signer refuses an intent that's missing any of the three ("intent.target is REQUIRED ...").

The verifier refuses a credential that leaves out anything the specification marks as required: the Vouch Protocol context in `@context`, a DID in `credentialSubject.id`, `intent.action`, `intent.target` (a grant may leave the target out) and `proof.created`. Every signer Vouch Protocol ships writes them all.

The verifier refuses a credential whose `resource` is missing or empty ("intent.resource is missing or is not a non-empty string"). With `expected_resource=` it also checks that the resource is the one you expect.

You can add more intent fields beyond these three (for example `reasoning`, `idempotency_key`). They pass through verification.

## The `proof` field

```json
{
    "@context": [
        "https://www.w3.org/ns/credentials/v2",
        "https://vouch-protocol.com/contexts/v1"
    ],
    "type": "DataIntegrityProof",
    "cryptosuite": "eddsa-jcs-2022",
    "verificationMethod": "did:web:agent.example.com#key-1",
    "proofPurpose": "assertionMethod",
    "created": "2026-05-13T10:00:00Z",
    "proofValue": "z..."
}
```

- `@context`: a copy of the credential's `@context`.
  - Proofs carry the document's `@context` as eddsa-jcs-2022 describes. That includes every proof of a proof set.
  - A proof without it (signed before 4.3.0) keeps verifying.
  - A proof `@context` that the credential's `@context` doesn't start with, value by value in the same order, is refused.
- `type`: always `DataIntegrityProof`
- `cryptosuite`: `eddsa-jcs-2022`, plus `mldsa44-jcs-2024` (post-quantum, on by default; `mldsa65-jcs-2024` is an option)
- `verificationMethod`: the DID Document `verificationMethod` ID (DID + `#fragment`). It names which key signed.
  - The DID before `#` must be the issuer's DID.
  - For a did:web issuer, the DID document's `id` must be that DID, the method's `controller` must be that DID, and the method must be listed under `assertionMethod`.
  - The verifier uses the key this method names, never another key in the document.
  - did:key credentials name their key the way the did:key method does: the key value is the fragment, `did:key:z6Mk...#z6Mk...`. For that Ed25519 proof, a verifier also accepts the earlier `did:key:z6Mk...#key-1`. It refuses any other fragment (another key's value, any other label) or none.
  - Post-quantum proofs keep `#key-2` (ML-DSA-44) and `#key-3` (SLH-DSA) for every DID method.
- `proofPurpose`: `assertionMethod`. A verifier refuses any other purpose.
- `created`: when the signature was made
- `proofValue`: the signature, multibase-encoded (a prefix letter says which encoding follows)
  - For `eddsa-jcs-2022`: `z` prefix + base58btc of the Ed25519 signature (64 bytes)
  - For `mldsa44-jcs-2024`: `u` prefix + base64url-nopad of the ML-DSA-44 signature (2,420 bytes)

By default `proof` is an ARRAY holding both of those proofs, one `eddsa-jcs-2022` and one `mldsa44-jcs-2024`, over the same document. That's a Data Integrity proof set. Each proof verifies on its own, and both must verify for the credential to be accepted. See `post-quantum.md`.

## Signing algorithm (eddsa-jcs-2022)

This is the `eddsa-jcs-2022` algorithm, step by step:

1. Take the credential without its `proof`.
2. Build the proof options (type, cryptosuite, verificationMethod, proofPurpose, created) and copy the credential's `@context` into them. The proof configuration is those options. The attached proof carries them too.
3. JCS-canonicalize both (RFC 8785). That writes each in one fixed form, so the same data always gives the same bytes.
4. SHA-256 each one and join the two hashes, the proof configuration's first: 64 bytes in all.
5. Ed25519-sign those 64 bytes.
6. base58btc-encode the signature, put `z` in front, and store it under `proof.proofValue`.

Verifiers also accept the earlier signing input (one SHA-256 over the credential with the unsigned proof attached). So credentials issued before this change keep verifying.

Write a whole number past 64 bits, such as an amount in wei, as text: `"100000000000000000001"`. A signed document holds whole numbers from -9223372036854775808 to 18446744073709551615. Signing and verifying refuse any other whole number, in every language, because JSON keeps only a rounded copy of it. A tool call whose arguments hold one is refused the same way.

By default the same document is signed a second time with ML-DSA-44, under its own proof configuration. That proof joins the `eddsa-jcs-2022` proof in the `proof` array. Its `proofValue` is `u` plus the base64url-nopad signature.

## LivePass type

A LivePass is a credential a vitals service (or a quorum of vitals services) gives an agent for an ongoing session. You can tell it by `type: ["VerifiableCredential", "LivePass"]`.

It carries the settings for how trust fades over time:

```json
{
    "type": ["VerifiableCredential", "LivePass"],
    "issuer": ["did:web:vitals.example.com"],
    "credentialSubject": {
        "id": "did:web:agent.example.com",
        "decayLambda": 0.01,
        "initialTrust": 1.0,
        "maxTtl": 3600,
        "scope": ["read", "write"]
    }
}
```

Verifiers use `decayLambda` to work out trust over time:

```
trust(t) = initialTrust * exp(-decayLambda * (now - issuedAt_seconds))
```

## Outcome-evidence credential types

Two more types record an agent's track record as evidence, instead of a score someone can change. They ship in the Python SDK as `vouch.accountability.outcomes`.

- `type: ["VerifiableCredential", "OutcomeCommitmentCredential"]` holds a verdict committed before its outcome is known.
  - The subject holds a `commitment` block (`algorithm: sha-256-jcs`, a multibase `digest`, and a `salted` flag).
  - It also holds a vendor-neutral `settlement` descriptor (`method`, `locator`, `resolutionCriteria`).
  - In private mode, the cleartext claim is withheld and only the digest is published.
- `type: ["VerifiableCredential", "OutcomeAttestationCredential"]` settles a commitment.
  - It's signed by the settler, who may differ from the committer.
  - It reveals the claim and salt, reproduces the committed digest, and records the observed `outcome`.
  - Verification rejects a settlement timestamped before its commitment.
  - With a timestamp anchor the verifier has checked, the commitment is also shown to come before the outcome.

See `outcome-evidence.md` for the full flow and code.

## DID Document layout

The DID Document is the companion to the credential. It's where a verifier finds the agent's public keys. It resolves via `did:web` or `did:key`.

```json
{
    "@context": ["https://www.w3.org/ns/did/v1"],
    "id": "did:web:agent.example.com",
    "verificationMethod": [
        {
            "id": "did:web:agent.example.com#key-1",
            "type": "Multikey",
            "controller": "did:web:agent.example.com",
            "publicKeyMultibase": "z6MkhaXg..."
        }
    ],
    "authentication": ["did:web:agent.example.com#key-1"],
    "assertionMethod": ["did:web:agent.example.com#key-1"]
}
```

For the post-quantum profile, add a second `verificationMethod` with the ML-DSA-44 Multikey (multicodec `mldsa-44-pub`, `0x1210`), and list it under `assertionMethod` too:

```json
{
    "verificationMethod": [
        {
            "id": "did:web:agent.example.com#key-1",
            "type": "Multikey",
            "publicKeyMultibase": "z6Mkh..."  // Ed25519
        },
        {
            "id": "did:web:agent.example.com#key-2",
            "type": "Multikey",
            "publicKeyMultibase": "u..."  // ML-DSA-44
        }
    ]
}
```

The Ed25519 Multikey is base58btc (`z`). The ML-DSA Multikey is base64url (`u`), as the W3C draft writes it, and a `z` one is refused.

For `did:web`, serve this at `https://agent.example.com/.well-known/did.json`.

## Test vectors

Test vectors are known inputs and outputs that every language must match. They live at `test-vectors/` in the repo:

- `test-vectors/jcs/` - JCS canonicalization edge cases
- `test-vectors/data-integrity-eddsa-jcs-2022/` - the `eddsa-jcs-2022` signing input and proofs
- `test-vectors/proof-set/` - the post-quantum proof set: two separate proofs, `eddsa-jcs-2022` and `mldsa44-jcs-2024`, over one credential
- `test-vectors/slhdsa128-jcs-2024/` - the `slhdsa128-jcs-2024` proof (SLH-DSA), and `test-vectors/proof-set/all-suites.json` - a proof set of all three proofs
- `test-vectors/require-suites/` - the verifier's `requireSuites` setting
- `test-vectors/hybrid-eddsa-mldsa44/` - a refusal vector: the earlier composite `hybrid-eddsa-mldsa44-jcs-2026` proof, refused by every verifier as of 4.0 (issue such credentials again as a proof set)
- `test-vectors/bitstring-status-list/` - BitstringStatusList encoding and the strict profile

Python, TypeScript, Go and the Rust core run these vectors.

## Common questions

**Q: Why not JWS / JWT?**
A: JWS Compact Serialization base64-wraps the credential. Vouch Protocol keeps it as plain JSON, so auditors and regulators can read it without decoding. Earlier Vouch Protocol drafts used JWS. v1.0+ uses Data Integrity.

**Q: Why `did:web` over `did:key`?**
A: Organizations that own a domain get `did:web` for free. `did:key` is for short-lived or fully decentralized agents.

**Q: Why two `@context` URIs?**
A: The first is the standard VC 2.0 context. The second is Vouch Protocol's extension, which defines the shape of the `intent` field.

**Q: Why is `validUntil` so short (5 minutes)?**
A: A short validity window limits the damage if a credential leaks. For long-running agents, use the Heartbeat Protocol with renewing LivePasses.
