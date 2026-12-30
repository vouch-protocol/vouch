"""Three ways a private key stays put: each device signs with its own key,
a lost root comes back from shares, and custodians sign together without
anyone holding the whole key."""

import vouch
from vouch import Signer
from vouch.identity.fleet import DeviceRegistry, enroll_device, verify_delegated_chain
from vouch.identity.recovery import recover_identity, split_identity
from vouch.identity.threshold import ThresholdSigner, generate_key

# 1. A root enrolls a phone. The phone makes its own key; the root signs a grant.
root, phone, other_device = (vouch.generate_identity() for _ in range(3))
registry = DeviceRegistry()
grant = enroll_device(
    Signer.from_keypair(root),
    device_did=phone.did,
    action="charge",
    target="api.bank",
    resource="https://api.bank/invoices",
)
registry.enroll(phone.did, grant)
# Each credential carries two proofs, Ed25519 and post-quantum ML-DSA. A did:key
# names the Ed25519 key alone, so the verifier pins each ML-DSA key.
mldsa_keys = {who.did: who.mldsa_keypair()[0] for who in (root, phone, other_device)}


def check(label, device, resource, expect):
    try:
        action = vouch.sign(
            device, action="charge", target="api.bank", resource=resource, parent_credential=grant
        )
    except ValueError as e:
        assert not expect, e
        return print(f"{label}: refused (the device's signer will not sign outside its grant)")
    result = verify_delegated_chain(
        [grant, action],
        trusted_root={root.did: root.public_key_jwk},
        revoked=registry.is_revoked,
        mldsa_key_resolver=mldsa_keys.get,
    )
    assert result.ok == expect, result.reason
    print(f"{label}: {'accepted' if result.ok else 'refused (' + str(result.reason) + ')'}")


check("phone charges invoices/42", phone, "https://api.bank/invoices/42", True)
check("phone charges a resource the grant never named", phone, "https://api.bank/payroll", False)
check(
    "a different device presents the phone's grant",
    other_device,
    "https://api.bank/invoices/42",
    False,
)
registry.revoke(phone.did)
check("phone was lost and the root revoked it", phone, "https://api.bank/invoices/43", False)

# 2. The root splits into 5 recovery shares. Any 3 bring it back; 2 are refused.
shares = split_identity(root, threshold=3, shares=5)
try:
    recover_identity(shares[:2])
    raise AssertionError("two shares should not be enough")
except ValueError as e:
    print(f"recover from 2 of 5 shares: refused ({e})")
assert recover_identity([shares[0], shares[2], shares[4]]).did == root.did
print("recover from 3 of 5 shares: same identity")

# 3. Three custodians share one key. Any two sign a normal credential together.
# A shared key is Ed25519 alone, so this credential carries that one proof.
group = generate_key(min_signers=2, max_signers=3)
key = group.group_public_key
signer = Signer.from_backend(
    did="did:key:" + key.public_key_multikey,
    public_key=key.public_key_jwk,
    sign=ThresholdSigner(group.shares[:2], key).sign,
)
credential = signer.sign(
    action="approve", target="treasury", resource="payments/7", post_quantum=False
)
assert vouch.verify(credential, key.public_key_jwk, require_post_quantum=False).valid
print("custodians A + B sign together: accepted (a standard Ed25519 signature)")
try:
    ThresholdSigner(group.shares[:1], key)
    raise AssertionError("one custodian should not be able to sign")
except ValueError:
    print("custodian A alone: refused (below the threshold of 2)")
