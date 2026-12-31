# Cross-Device Identity Reference

This gives you one identity across many devices, without ever copying the private key.

Here's how it works:

- Each device holds its own key.
- A root identity delegates limited authority to each device (it signs a grant).
- A verifier ties any device's action back to the trusted root.
- Lose a device and you revoke it. Lose all of them and you rebuild the root from recovery shares.

This builds on delegation chains (see the Delegation reference). The Python and TypeScript SDKs ship the helpers described here. In Python they live in `vouch.identity.fleet` and `vouch.identity.recovery`. The credential wire format is unchanged.

## When to use it

- A person or organization uses several devices (phones, laptops, smart devices) and wants one identity across all of them.
- You never want a private key to travel between devices or sit on a server.
- You need to revoke one lost device without rotating the whole identity.
- You need the root identity to survive the loss of every device.

## The model

- Root identity: the long-lived anchor, kept off day-to-day devices.
- Device identity: each device makes its OWN key locally (often a did:key). The key never leaves the device.
- Grant: the root signs a limited, time-bound delegation to a device's DID.
- Action: the device signs with its own key, chained under the grant.
- Verification: a relying party (whoever receives the action) checks the whole chain back to the trusted root.

What moves between devices is authority (a signed grant), never key material.

Think of a company credit card. The company never hands out its master account. Each employee gets their own card with their own limit, and one lost card can be cancelled on its own.

## Enroll a device


```python
from vouch import AgentIdentity
from vouch.identity.fleet import enroll_device

root = AgentIdentity("alice.example")
trusted_root = {root.did: root.public_key_jwk}

phone = AgentIdentity()  # a did:key minted on the phone
grant = enroll_device(
    root,
    device_did=phone.did,
    action="charge",
    target="api.bank",
    resource="https://api.bank/invoices",
)
```

`AgentIdentity` holds an identity and signs with it.

## Sign and verify

```python
from vouch.identity.fleet import verify_delegated_chain

action = phone.sign(
    action="charge",
    target="api.bank",
    resource="https://api.bank/invoices/42",
    parent_credential=grant,
)

# Two signatures on each step, so give the ML-DSA key of the root and the device.
mldsa_keys = {who.did: who.signer.public_key_mldsa_multikey() for who in (root, phone)}
result = verify_delegated_chain([grant, action], trusted_root=trusted_root,
                                mldsa_key_resolver=mldsa_keys.get)
assert result.ok
```

`verify_delegated_chain` confirms that:

- every signature is good,
- each step is authorized by the one before it (the child's issuer is the parent's delegatee),
- the resource only narrows,
- the validity windows nest.

Pass the credentials root first: `[root_grant, ...intermediate grants, leaf_action]`.

A grant that passes on part of a device's scope names the grant above it by `parentGrantDigest`. So each one is presented right after the credential it was made under.

Before any signature is checked, the list's order is checked from the credentials alone:

- Every entry must be a JSON object (`credential {i} is not a JSON object`).
- The first credential carries no digest and no non-empty `delegationChain`.
- A later credential that carries a digest carries the digest of the one before it.
- One that embeds its own chain (the older nested form) ends that chain with the credential before it.
- A mismatch is refused as `credential {i}: delegation_parent_mismatch`.
- A digest that isn't a string, a chain that isn't a list, or both together is refused as `credential {i}: malformed_delegation`.
- A credential with neither is read as before.

When a chain is refused, `result.reason` says why, and `result.code` has one fixed word for it, such as `delegation_parent_mismatch`. The code is spelled the same in every language, so your program can match on it. The list of codes is in the Troubleshooting Reference, under "Reading a refusal".

## Revoke a lost device

```python
from vouch.identity.fleet import DeviceRegistry

registry = DeviceRegistry()
registry.enroll(phone.did, grant)

registry.revoke(phone.did)

result = verify_delegated_chain(
    [grant, action], trusted_root=trusted_root, revoked=registry.is_revoked,
    mldsa_key_resolver=mldsa_keys.get,
)
assert not result.ok
```

Here `result.code` is `delegation_revoked`.

The `revoked` argument accepts any of these, so you can back it with your own store:

- a `DeviceRegistry.is_revoked` callable,
- a set of revoked DIDs or credential ids,
- any `is_revoked(id) -> bool` function.

## Recover the root

You split the identity into shares. Any threshold of them (say, any two of three) brings it back. Fewer than the threshold reveal nothing.

Give the shares to guardians or keep them in separate places.

The shares carry the whole identity. Each set holds the DID, the Ed25519 key and any further keys, such as the ML-DSA-44 post-quantum key in `#key-2`, plus a check value. Shares start with `vouch-recovery-2:`.

```python
from vouch.identity.recovery import split_identity, recover_identity
from vouch.keys import KeyManager

keys = KeyManager().load_identity("did:web:root.example", password)
shares = split_identity(keys, threshold=2, shares=3)      # give one to each guardian

# Later, on a new device, any two shares bring the identity back, post-quantum key included.
recovered = recover_identity([shares[0], shares[2]])
KeyManager().create_identity(recovered, password)
```

When the shares carry no DID, `recover_identity(shares, did=...)` names the identity:

- Shares from before the `vouch-recovery-2:` format don't hold the DID, so pass the DID to recover them.
- `vouch-recovery-2:` shares made without a DID, with none from the caller, give the identity's did:key.

**In other languages:**

- TypeScript: `splitIdentity({ privateKeyJwk, did, additionalKeys }, { threshold, shares })` makes the shares. `recoverIdentity(shares)` returns the key, the DID and `additionalKeys`.
- Go: the whole-identity pair is `signer.SplitBackup` and `signer.RecoverBackup`. The older `SplitIdentity` and `RecoverIdentity` make seed-only shares.
- Rust core: `recovery::split_backup` and `recover_backup`, and `recovery_json::split_identity_keys` and `recover_identity`. For `vouch-recovery-2:` shares made without a DID, `recover_backup` leaves `did` as `None`, while `recovery_json::recover_identity` and the bindings give the did:key.
- Bindings: `recovery_split_identity_keys` and `recovery_recover_identity`. In .NET they're `RecoverySplitIdentityKeys` and `RecoveryRecoverIdentity`. In JVM and Swift, `recoverySplitIdentityKeys` and `recoveryRecoverIdentity`. In C, `vouch_recovery_split_identity_keys` and `vouch_recovery_recover_identity`.

This is the recovery and escrow path. The key is put back together only during a deliberate recovery. So do it on a trusted device and re-seal afterwards.

It's different from threshold signing, where the key is never put back together.

## Security notes

- Trust is anchored only in `trusted_root`. The root credential's issuer must appear there. Other links find their key from that map, then did:key, then did:web.
- Resolving a did:key proves the key matches the name. It doesn't prove who someone is in the real world. So the root anchor is what establishes trust.
- Revocation is checked at verify time, against the revocation source the verifier supplies. So the relying party decides what counts as revoked.
- Recovery checks its input:
  - Too few shares give a clear error ("this backup needs N shares").
  - A damaged or altered share is an error.
  - Shares from two different backups are refused.
  - A DID passed to recovery that disagrees with the shares is refused.
  - A share at index 0, a threshold below 2, line breaks inside a share and loose base64 are refused.
  - Spaces and line breaks around a share are fine.
- Shares made before the `vouch-recovery-2:` format still recover the Ed25519 key when you pass the DID. For checked shares, use `split_identity`. `split_secret` and `combine_shares` work on raw bytes.
- Fewer shares than the threshold reveal nothing about the keys.
- Splitting checks that the ML-DSA-44 private key belongs to its public key, with no post-quantum library needed. It refuses a key that doesn't match, or the same key given twice.

## API summary

- `enroll_device(root, device_did=, action=, target=, resource=, valid_seconds=)`
- `verify_delegated_chain(credentials, trusted_root=, revoked=, require_action=, ...)`
- `DeviceRegistry()` with `enroll`, `revoke`, `is_revoked`, `active_devices`
- `split_identity(keys, threshold=, shares=)` and `recover_identity(shares, did=)`
- Byte-level primitives: `split_secret(secret, threshold=, shares=)` and `combine_shares(shares)`

The TypeScript SDK exposes the same surface with camelCase names (`enrollDevice`, `verifyDelegatedChain`, `DeviceRegistry`, `splitIdentity`, `recoverIdentity`).
