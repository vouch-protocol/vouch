# Composite proof refusal vector

`vector.json` holds one credential signed with the v1.6.x composite proof:
a single proof object with the cryptosuite `hybrid-eddsa-mldsa44-jcs-2026`,
whose `proofValue` is the multibase encoding of an Ed25519 signature
followed by an ML-DSA-44 signature.

Both signatures in the credential are valid for the published keys. The
credential is here so every implementation can show that it refuses it.

As of 4.0, every Vouch Protocol verifier (Python, TypeScript, Go, Rust and
the bindings over the Rust core) refuses this credential, with or without
the ML-DSA-44 key. One proof object is an `eddsa-jcs-2022` proof or it is
refused, and the reason is:

    a proof uses an unsupported cryptosuite

Issue such credentials again as a proof set: a `proof` array with one
`eddsa-jcs-2022` proof and one `mldsa44-jcs-2024` proof (see
`../proof-set/`).

## What an implementation checks

1. Verify `signed_credential` at the time in `now`, with the Ed25519 key and
   the ML-DSA-44 key. The answer is `expected.valid` (false) and the reason
   is `expected.reason`.
2. Verify it again without the ML-DSA-44 key. The answer is the same.
3. No API of the implementation produces a proof with this cryptosuite.

## Files

- `vector.json`: the credential, the keys, the time to verify at, and the
  expected answer. The Ed25519 and ML-DSA-44 keys are also used by other
  vectors in this directory tree.
- `generation-params.json`: notes on how the credential was made.

`expected_canonical_sha256_b64` is the SHA-256 of the JCS form of the
credential with its unsigned proof attached. Implementations still use it to
check their JCS and SHA-256 pipeline on a real credential.

Do not edit `signed_credential` or the keys by hand.
