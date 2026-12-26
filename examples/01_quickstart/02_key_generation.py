#!/usr/bin/env python3
"""
02_key_generation.py - Create and Manage Your Identity

Learn how to:
- Create an identity (a did:key, so nothing needs to be hosted)
- Keep the private key inside the AgentIdentity, or export it on purpose
- Save an identity to an encrypted keystore and load it back

Run: python 02_key_generation.py
"""

import json
import tempfile

import vouch
from vouch.keys import KeyManager

# =============================================================================
# OPTION 1: Create a New Identity
# =============================================================================

print("Option 1: Create a new identity")

# With no domain the identity is a did:key: the DID contains the public key, so
# anyone can verify it offline. persist=False keeps it in memory only (nothing
# is written to your keyring or disk).
agent = vouch.AgentIdentity(persist=False)
print(f"   DID: {agent.did}")
print(f"   Public key (JWK): {agent.public_key_jwk[:40]}...")

# The private key stays inside the AgentIdentity. Reading it is blocked on purpose.
try:
    _ = agent.private_key_jwk
except PermissionError:
    print("   The private key is not handed out unless you ask for it.")

# =============================================================================
# OPTION 2: Sign With It
# =============================================================================

print("\nOption 2: Sign with the identity")

credential = agent.sign(action="test", target="demo", resource="https://example.org/demo")
print(f"   Signed a credential, issuer: {credential['issuer']}")

# =============================================================================
# OPTION 3: Save the Key to a File (Simple)
# =============================================================================

print("\nOption 3: Save the key to a file")

# allow_key_export=True lets you read the raw key to store it yourself.
exportable = vouch.AgentIdentity(persist=False, allow_key_export=True)

with tempfile.TemporaryDirectory() as work_dir:
    key_file = f"{work_dir}/vouch_key.json"
    with open(key_file, "w") as f:
        json.dump({"did": exportable.did, "private_key_jwk": exportable.private_key_jwk}, f)
    print(f"   Saved identity to {key_file}")

    # Load it back. AgentIdentity.load rebuilds the same identity; no new one is made.
    with open(key_file) as f:
        saved = json.load(f)
    loaded = vouch.AgentIdentity.load(saved["private_key_jwk"], saved["did"])
    print(f"   Loaded identity: {loaded.did}")
    print(f"   Same identity: {loaded.did == exportable.did}")

# =============================================================================
# OPTION 4: Encrypted Storage With KeyManager
# =============================================================================

print("\nOption 4: Encrypted storage with KeyManager")

with tempfile.TemporaryDirectory() as key_dir:
    manager = KeyManager(key_dir=key_dir)

    # Save with a password; the private key is encrypted on disk.
    manager.save_identity(exportable.keypair, password="demo-password-123")
    print(f"   Saved encrypted identity: {exportable.did}")

    # Load with the password.
    restored = manager.load_identity(exportable.did, password="demo-password-123")
    print(f"   Loaded encrypted identity: {restored.did}")

    print(f"   Stored identities: {len(manager.list_identities())}")

# =============================================================================
# OPTION 5: Multiple Identities
# =============================================================================

print("\nOption 5: Multiple identities")

alice = vouch.AgentIdentity(persist=False)
bob = vouch.AgentIdentity(persist=False)
charlie = vouch.AgentIdentity(persist=False)

print(f"   Alice DID:   {alice.did}")
print(f"   Bob DID:     {bob.did}")
print(f"   Charlie DID: {charlie.did}")

# Each one has its own key, so each has its own identity.

print("\nYou now know how to manage Vouch Protocol identities.")
