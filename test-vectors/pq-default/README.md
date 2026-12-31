# Post-quantum by default

`vector.json` checks the 5.0 default in every language: a new identity signs
two proofs (`eddsa-jcs-2022` and an ML-DSA proof), and a verifier refuses a
credential that carries the Ed25519 proof alone unless it opts out
(`requirePostQuantum: false`).

Each case gives a credential, the issuer's keys the verifier pins
(`keys.ed25519`, and `keys.mldsa` when the case has one, as a Multikey), the
verifier's clock (`now`), and the verdict under the defaults
(`expect.default`) and under the opt-out (`expect.optOut`).

Regenerate it with:

    PYTHONPATH=. python test-vectors/pq-default/generate.py

ML-DSA signatures are randomized, so every run writes new keys and proofs.
Every proof is created at the vector's signing time (`2026-12-28T12:00:00Z`),
never later than `now`.

## The ML-DSA key of a did:key issuer

The issuers here are `did:key` identities. A `did:key` encodes only its
Ed25519 key, so its DID document has no entry for the ML-DSA key, and the
ML-DSA proof's `verificationMethod` (`did:key:z6Mk...#key-2`) cannot be
resolved from the DID alone. A verifier checks that proof with the ML-DSA key
it pins (`keys.mldsa` here). A verifier that finds keys only by resolving the
DID cannot check the ML-DSA proof of a `did:key` issuer; a `did:web` or
`did:webvh` issuer publishes its ML-DSA key in its DID document instead.

## Cases worth knowing

- `tampered-ed25519-proof` flips the lowest bit of the signature's S. The
  signature stays well formed, so the refusal is always "the signature does
  not verify".
- `z-ml-dsa-key` pins the ML-DSA key in the retired base58btc ("z")
  spelling. Every language refuses it with "ML-DSA and SLH-DSA keys are now
  written in base64url (u), as in the W3C draft".
- `legacy-suite-id` and `legacy-signing-input` are refused since 5.0: the
  pre-alignment `mldsa44-jcs-2026` name, and the pre-alignment signing input
  under the W3C name.
