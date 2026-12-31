# Threshold Signing Reference

Threshold signing splits one signing key among several people (custodians).
Any agreed number of them, the threshold, can sign together. Fewer than that
can't sign at all.

You'd use it when one signature should need several people to agree. Think of
a bank vault that needs two of three managers to turn their keys at once.

The scheme is FROST(Ed25519). The full private key never exists whole, at any
point, not even during signing. The result is a standard Ed25519 signature. So
it verifies exactly like any other Vouch Protocol credential, and there's no
new proof type.

In Python it lives in `vouch.identity.threshold`. It's available in every SDK:
Python, TypeScript, Go, JVM, .NET, C and Swift. All seven bind the same audited
Rust core: the `frost-ed25519` crate from the Zcash Foundation (RFC 9591). So
every language produces byte-identical results from one implementation, instead
of each language having its own separately reviewed copy.

## When to use it

- **A decision needs several people to agree before it's signed.** For example
  a board, an on-call rotation or a set of co-founders. The key itself enforces
  this, so it can't be bypassed the way a policy rule could.
- **You want no single point of compromise.** No one custodian ever holds a
  complete key, and that includes the coordinator.
- **You sign again and again**, as a live service or a vitals service does. This is
  what sets it apart from root-identity recovery (see the Cross-Device Identity
  reference). Recovery rebuilds a key once, for a deliberate restore. Threshold
  signing never rebuilds it at all.

## The model

The ceremony runs in four steps:

1. **Generate.** A dealer mints `max_signers` key shares and one group public
   key. Any `min_signers` of the shares can sign together. This creates a fresh
   identity that is threshold from the start. It doesn't convert an existing
   single-key Ed25519 identity: a standard Ed25519 seed can't be used directly
   as a FROST share. So treat a threshold identity as its own identity from day
   one.
2. **Commit (round 1).** Each signer taking part makes single-use nonces (random
   values it keeps secret and never sends) and a public commitment (safe to
   share).
3. **Sign share (round 2).** Each signer gets the message and every
   participant's commitment. It produces a signature share from its own key
   share and nonces.
4. **Aggregate.** A coordinator combines the signature shares into one final,
   standard Ed25519 signature, over the same group public key.

## Generate a threshold identity

```python
from vouch.identity import threshold

generated = threshold.generate_key(min_signers=2, max_signers=3)
# generated.shares: 3 KeyShare objects, distribute one to each custodian
# generated.group_public_key: the identity's public key
```

## Sign with a threshold of custodians

`ThresholdSigner` runs the whole commit, sign-share and aggregate ceremony in
one call. It's for a coordinator that holds enough shares to sign, such as a
service with several custodian shares mounted, or a test harness.

A real multi-device ceremony works differently. Each device calls `commit`,
`sign_share` and `aggregate` directly, and passes commitments and shares over
the network.

```python
from vouch import Signer
from vouch.identity.threshold import ThresholdSigner

threshold_signer = ThresholdSigner(
    generated.shares[:2], generated.group_public_key
)

signer = Signer.from_backend(
    did="did:web:agent.example",
    public_key=generated.group_public_key.public_key_jwk,
    sign=threshold_signer.sign,
)
# A shared key is an Ed25519 key, so this credential carries that one signature.
credential = signer.sign(action="read", target="t", resource="https://x/y", post_quantum=False)
```

The callback in `Signer.from_backend` signs a digest and returns a signature.
A `ThresholdSigner` fits straight in. So the rest of the Signer, and every
verifier, never knows a threshold ceremony made the signature.

## Verify

The combined signature is a standard Ed25519 signature over
`group_public_key`. Verifiers expect two signatures by default, so tell this one
that the group signs with one (`require_post_quantum=False`, or
`"credential": {"requirePostQuantum": false}` in a policy):

```python
from vouch import Verifier

valid, _ = Verifier.verify(
    credential,
    public_key=generated.group_public_key.public_key_jwk,
    require_post_quantum=False,
)
assert valid
```

## Security notes

- `generate_key` mints a fresh identity. It can't convert an existing
  single-key Ed25519 identity. That identity's private scalar is not generally
  a canonical element of the group order that FROST's scalar field uses. Enroll
  a threshold identity as a device or root the same way you enroll any other
  Vouch Protocol identity.
- Nonces from `commit` are single-use. Reusing them for more than one
  `sign_share` call leaks the signer's key share.
- Aggregation checks itself. The core checks the combined signature against the
  group public key before returning it, and refuses to return an invalid
  signature.
- On purpose, there's no "reconstruct" function anywhere in this API. Nothing
  here takes key shares and returns a seed or a private scalar.

## API summary

- `generate_key(min_signers, max_signers)` -> shares and a group public key
- `commit(key_share)` -> single-use nonces and a public commitment
- `sign_share(message, key_share, nonces, commitments_by_participant)` -> a
  signature share
- `aggregate(message, commitments_by_participant, shares_by_participant,
  group_public_key)` -> the final Ed25519 signature
- `ThresholdSigner(shares, group_public_key)` with `.sign(digest)`, for
  plugging into `Signer.from_backend`

Every SDK has the same four-step ceremony and the same convenience signer,
spelled in that language's own casing. For example `ThresholdGenerateKey` in
Go, and `thresholdGenerateKey` in TypeScript and Swift.
