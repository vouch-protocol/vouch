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
from vouch import Agent

root = Agent("alice.example")
trusted_roots = {root.did: root.public_key_jwk}
```

## 2. Enroll a device

Each device mints its own key. The root delegates a scope to that device's DID.
The root never sees the device's private key.

```python
from vouch import enroll_device

phone = Agent()  # a did:key minted on the phone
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
from vouch import verify_delegated_chain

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
by the one before it, that the resource only narrows, and that the validity
windows nest.

## 4. Revoke a lost device

Track devices with a `DeviceRegistry` and revoke one when it is lost. Its actions
stop verifying; other devices are unaffected.

```python
from vouch import DeviceRegistry

registry = DeviceRegistry()
registry.enroll(phone.did, grant)

registry.revoke(phone.did)

result = verify_delegated_chain(
    [grant, action], trusted_roots=trusted_roots, revoked=registry.is_revoked
)
assert not result.ok
```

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
from vouch import split_identity, recover_identity
from vouch.keys import KeyManager

keys = KeyManager().load_identity("did:web:root.example", password)
shares = split_identity(keys, threshold=2, shares=3)      # give one to each guardian

# Later, any two shares bring the identity back, post-quantum key included.
recovered = recover_identity([shares[0], shares[2]])
KeyManager().create_identity(recovered, password)
```

`recover_identity(shares, did=...)` names the identity when the shares carry no
DID. In TypeScript, `splitIdentity({ privateKeyJwk, did, additionalKeys }, { threshold, shares })`
makes the shares and `recoverIdentity(shares)` returns the key, the DID and
`additionalKeys`. In Go it is `signer.SplitBackup`. In the Rust core and its
wrappers it is `recovery_split_identity` and `recovery_split_identity_keys`
(`RecoverySplitIdentityKeys` in .NET, `recoverySplitIdentityKeys` in JVM and
Swift).

Recovery checks its input. Too few shares give a clear error ("this backup needs
N shares"), a damaged or altered share is an error, shares from two different
backups are refused, and a DID passed to recovery that disagrees with the shares
is refused. Shares made before the `vouch-recovery-2:` format still recover the
Ed25519 key.

The recovered key is identical to the original, so it can enroll new devices and
carry on as the same identity.

## What travels, and what does not

- The private key of a device never leaves that device.
- The root's key is only ever assembled during a deliberate recovery; do that on
  a trusted device and re-seal afterwards.
- What moves between devices is authority (a signed grant), never key material.
