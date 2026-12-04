# Cross-Device Identity Reference

One identity across many devices, without ever copying the private key. Each
device holds its own key; a root identity delegates scoped authority to each
device; a verifier ties any device's action back to the trusted root. Lose a
device and you revoke it; lose all of them and you rebuild the root from recovery
shares.

This builds directly on delegation chains (see the Delegation reference). The
Python and TypeScript SDKs ship the helpers described here (in Python they live in `vouch.identity.fleet` and `vouch.identity.recovery`); the credential wire
format is unchanged.

## When to use it

- A person or organization uses several devices (phones, laptops, smart devices)
  and wants one identity across all of them.
- You never want a private key to travel between devices or sit on a server.
- You need to revoke a single lost device without rotating the whole identity.
- You need the root identity to survive the loss of every device.

## The model

- Root identity: the durable anchor, kept off day-to-day devices.
- Device identity: each device mints its OWN key locally (often a did:key). The
  key never leaves the device.
- Grant: the root signs a scoped, time-bound delegation to a device's DID.
- Action: the device signs with its own key, chained under the grant.
- Verification: a relying party checks the whole chain back to the trusted root.

What moves between devices is authority (a signed grant), never key material.

## Enroll a device

```python
from vouch import Agent
from vouch.identity.fleet import enroll_device

root = Agent("alice.example")
trusted_roots = {root.did: root.public_key_jwk}

phone = Agent()  # a did:key minted on the phone
grant = enroll_device(
    root,
    device_did=phone.did,
    action="charge",
    target="api.bank",
    resource="https://api.bank/invoices",
)
```

## Sign and verify

```python
from vouch.identity.fleet import verify_delegated_chain

action = phone.sign(
    action="charge",
    target="api.bank",
    resource="https://api.bank/invoices/42",
    parent_credential=grant,
)

result = verify_delegated_chain([grant, action], trusted_roots=trusted_roots)
assert result.ok
```

`verify_delegated_chain` confirms every signature, that each step is authorized
by the one before it (the child's issuer is the parent's delegatee), that the
resource only narrows, and that the validity windows nest. The credentials are
ordered root-first: `[root_grant, ...intermediate grants, leaf_action]`.
A grant that passes on part of a device's scope names the grant above it by
`parentGrantDigest`, so each one is presented right after the credential it was made under. Before any credential is verified, the
list is checked from the credentials alone. Every entry must be a JSON object (`credential {i} is not a
JSON object`). The first credential carries no digest and no non-empty `delegationChain`. A later
credential that carries a digest carries the digest of the one before it, and one that embeds its own
chain (the older nested form) ends that chain with the credential before it. A mismatch is refused as
`credential {i}: delegation_parent_mismatch`. A digest that is not a string, a chain that is not a list,
or both together is refused as `credential {i}: malformed_delegation`. A credential with neither is read
as before.

## Revoke a lost device

```python
from vouch.identity.fleet import DeviceRegistry

registry = DeviceRegistry()
registry.enroll(phone.did, grant)

registry.revoke(phone.did)

result = verify_delegated_chain(
    [grant, action], trusted_roots=trusted_roots, revoked=registry.is_revoked
)
assert not result.ok
```

The `revoked` argument accepts a `DeviceRegistry.is_revoked` callable, a set of
revoked DIDs or credential ids, or any `is_revoked(id) -> bool` function, so you
can back it with your own store.

## Recover the root

Split the identity into shares so any threshold of them bring it back.
Distribute the shares to guardians or separate locations. Fewer than the
threshold reveal nothing.

The shares carry the whole identity. Each set holds the DID, the Ed25519 key and
any further keys, such as the ML-DSA-44 post-quantum key in `#key-2`, plus a
check value. Shares start with `vouch-recovery-2:`.

```python
from vouch.identity.recovery import split_identity, recover_identity
from vouch.keys import KeyManager

keys = KeyManager().load_identity("did:web:root.example", password)
shares = split_identity(keys, threshold=2, shares=3)      # give one to each guardian

# Later, on a new device, any two shares bring the identity back, post-quantum key included.
recovered = recover_identity([shares[0], shares[2]])
KeyManager().create_identity(recovered, password)
```

`recover_identity(shares, did=...)` names the identity when the shares carry no
DID. Shares from before the `vouch-recovery-2:` format do not hold the DID, so
pass the DID to recover them. `vouch-recovery-2:` shares made without a DID,
with none from the caller, give the identity's did:key.

In TypeScript, `splitIdentity({ privateKeyJwk, did, additionalKeys }, { threshold, shares })`
makes the shares and `recoverIdentity(shares)` returns the key, the DID and
`additionalKeys`. In Go the whole-identity pair is `signer.SplitBackup` and
`signer.RecoverBackup` (the older `SplitIdentity` and `RecoverIdentity` make
seed-only shares). In the Rust core it is `recovery::split_backup` and
`recover_backup`, and `recovery_json::split_identity_keys` and `recover_identity`.
For `vouch-recovery-2:` shares made without a DID, `recover_backup` leaves `did`
as `None`, while `recovery_json::recover_identity` and the bindings give the
did:key. The bindings expose `recovery_split_identity_keys` and `recovery_recover_identity`
(`RecoverySplitIdentityKeys` and `RecoveryRecoverIdentity` in .NET,
`recoverySplitIdentityKeys` and `recoveryRecoverIdentity` in JVM and Swift,
`vouch_recovery_split_identity_keys` and `vouch_recovery_recover_identity` in C).

This is the recovery and escrow path. The key is reconstructed only during a
deliberate recovery, so do it on a trusted device and re-seal afterwards. It is
distinct from threshold signing, where the key is never reassembled.

## Security notes

- Trust is anchored only in `trusted_roots`. The root credential's issuer must
  appear there; other links resolve their key from that map, then did:key, then
  did:web.
- did:key resolution authenticates self-consistency, not real-world identity, so
  the root anchor is what establishes trust.
- Revocation is enforced at verify time against the oracle the verifier supplies,
  so the relying party controls the revocation source of truth.
- Recovery checks its input. Too few shares give a clear error ("this backup
  needs N shares"), a damaged or altered share is an error, shares from two
  different backups are refused, and a DID passed to recovery that disagrees
  with the shares is refused. A share at index 0, a threshold below 2, line
  breaks inside a share and loose base64 are refused. Spaces and line breaks
  around a share are fine. Shares made before the `vouch-recovery-2:` format
  still recover the Ed25519 key when you pass the DID. For checked shares, use
  `split_identity`.
  `split_secret` and `combine_shares` work on raw bytes.
- Fewer shares than the threshold reveal nothing about the keys.
- Splitting checks that the ML-DSA-44 private key belongs to its public key,
  with no post-quantum library needed, and refuses a key that does not, or
  the same key given twice.

## API summary

- `enroll_device(root, device_did=, action=, target=, resource=, valid_seconds=)`
- `verify_delegated_chain(credentials, trusted_roots=, revoked=, require_action=, ...)`
- `DeviceRegistry()` with `enroll`, `revoke`, `is_revoked`, `active_devices`
- `split_identity(keys, threshold=, shares=)` and `recover_identity(shares, did=)`
- Byte-level primitives: `split_secret(secret, threshold=, shares=)` and
  `combine_shares(shares)`

The TypeScript SDK exposes the same surface with camelCase names
(`enrollDevice`, `verifyDelegatedChain`, `DeviceRegistry`, `splitIdentity`,
`recoverIdentity`).
