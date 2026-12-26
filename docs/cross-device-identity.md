# Cross-device identity

One identity across all your devices, without ever copying your private key.

Each device makes its own key and keeps it local. Your root identity signs a
scoped permission slip (a delegation grant) for each device. Anyone verifying an
action can trace it back to your trusted root. Lose a device and you revoke it;
lose all of them and you rebuild the root from recovery shares.

The full runnable version is `examples/cross_device_identity.py`.

## 1. A root identity

The root is your durable anchor. Keep it off day-to-day devices.

```python
from vouch import AgentIdentity

root = AgentIdentity("alice.example")
trusted_root = {root.did: root.public_key_jwk}
```

`AgentIdentity` holds an identity and signs with it. `Agent` is the same class under its older name, so code that uses `Agent` keeps working.

## 2. Enroll a device

Each device mints its own key. The root delegates a scope to that device's DID.
The root never sees the device's private key.

```python
from vouch.identity.fleet import enroll_device

phone = AgentIdentity()  # a did:key minted on the phone
grant = enroll_device(
    root,
    device_did=phone.did,
    action="charge",
    target="api.bank",
    resource="https://api.bank/invoices",
)
```

## 3. Sign and verify

The device signs actions with its own key, chained under the grant. A verifier
checks the whole chain back to the trusted root.

```python
from vouch.identity.fleet import verify_delegated_chain

action = phone.sign(
    action="charge",
    target="api.bank",
    resource="https://api.bank/invoices/42",
    parent_credential=grant,
)

result = verify_delegated_chain([grant, action], trusted_root=trusted_root)
assert result.ok
```

`verify_delegated_chain` confirms every signature, that each step is authorized
by the one before it, that the resource only narrows, and that the validity
windows nest.

The credentials are presented root first. A grant that passes on part of a
device's scope names the grant above it by `parentGrantDigest`, so each one is presented right after the credential it was made under. Before any credential is verified, the
list is checked from the credentials alone. Every entry must be a JSON object (`credential {i} is not a
JSON object`). The first credential carries no digest and no non-empty `delegationChain`. A later
credential that carries a digest carries the digest of the one before it, and one that embeds its own
chain (the older nested form) ends that chain with the credential before it. A mismatch is refused as
`credential {i}: delegation_parent_mismatch`. A digest that is not a string, a chain that is not a list,
or both together is refused as `credential {i}: malformed_delegation`. A credential with neither is read
as before.

When a chain is refused, `result.reason` says why, and `result.code` has one fixed word for it, such as
`delegation_parent_mismatch`. The code is spelled the same in every language, so your program can match
on it.

## 4. Revoke a lost device

Track devices with a `DeviceRegistry` and revoke one when it is lost. Its actions
stop verifying; other devices are unaffected.

```python
from vouch.identity.fleet import DeviceRegistry

registry = DeviceRegistry()
registry.enroll(phone.did, grant)

registry.revoke(phone.did)

result = verify_delegated_chain(
    [grant, action], trusted_root=trusted_root, revoked=registry.is_revoked
)
assert not result.ok
```

Here `result.code` is `delegation_revoked`.

The `revoked` argument also accepts a plain set of DIDs or credential ids, or any
`is_revoked(id) -> bool` callable, so you can back it with your own store.

## 5. Recover the root

Split the identity into shares so any threshold of them bring it back. Hand
shares to guardians or separate locations. Fewer than the threshold reveal
nothing.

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

Recovery checks its input. Too few shares give a clear error ("this backup needs
N shares"), a damaged or altered share is an error, shares from two different
backups are refused, and a DID passed to recovery that disagrees with the shares
is refused. A share at index 0, a threshold below 2, line breaks inside a share
and loose base64 are refused. Spaces and line breaks around a share are fine.
Shares made before the `vouch-recovery-2:` format still recover the Ed25519 key
when you pass the DID. For checked shares, use `split_identity`. `split_secret` and `combine_shares`
work on raw bytes.

Fewer shares than the threshold reveal nothing about the keys.
Splitting checks that the ML-DSA-44 private key belongs to its public key,
with no post-quantum library needed, and refuses a key that does not, or the
same key given twice.

The recovered key is identical to the original, so it can enroll new devices and
carry on as the same identity.

## What travels, and what does not

- The private key of a device never leaves that device.
- The root's key is only ever assembled during a deliberate recovery; do that on
  a trusted device and re-seal afterwards.
- What moves between devices is authority (a signed grant), never key material.
