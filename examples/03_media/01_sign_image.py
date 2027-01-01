#!/usr/bin/env python3
"""
01_sign_image.py - Sign an Image with Vouch Protocol

Learn how to:
- Sign images with your agent's two keys, Ed25519 and ML-DSA (no certificates needed!)
- Create .vouch sidecar files
- Understand the signature structure

Run: python 01_sign_image.py my_photo.jpg
"""

import sys
from pathlib import Path

from vouch import Signer, generate_identity
from vouch.profiles.media.native import sign_image_native

# =============================================================================
# Generate or load your identity
# =============================================================================

signer = Signer.from_keypair(generate_identity())
did = signer.get_did()
print(f"🔑 Generated DID: {did[:40]}...")

# =============================================================================
# Sign an image
# =============================================================================

# Use provided image or default
image_path = sys.argv[1] if len(sys.argv) > 1 else "sample.jpg"

if not Path(image_path).exists():
    print("⚠️  Creating sample image for demo...")
    from PIL import Image

    img = Image.new("RGB", (800, 600), color="steelblue")
    img.save(image_path)

# Sign it!
result = sign_image_native(
    source_path=image_path,
    private_key=signer,  # holds both keys
    did=did,
    display_name="Alice Photographer",
    email="alice@example.com",
    credential_type="PRO",  # FREE or PRO
)

if result.success:
    print("\n✅ Image signed successfully!")
    print(f"   Original:  {result.source_path}")
    print(f"   Signed:    {result.output_path}")
    print(f"   Sidecar:   {result.sidecar_path}")

    print("\n📋 Signature Details:")
    print(f"   Version:   {result.signature.version}")
    print(f"   Signer:    {result.signature.display_name}")
    print(f"   DID:       {result.signature.did[:30]}...")
    print(f"   Timestamp: {result.signature.timestamp}")
    print(f"   Hash:      {result.signature.image_hash[:20]}...")

    # The DID names the Ed25519 key alone, so the reader needs the other one too.
    key_file = Path(f"{result.output_path}.mldsa-key")
    key_file.write_text(signer.public_key_mldsa_multikey())
    print(f"\n🔑 Your second public key, for whoever checks the image: {key_file}")
else:
    print(f"❌ Error: {result.error}")

# =============================================================================
# What gets created?
# =============================================================================

print("""
📁 FILES CREATED:
   photo.jpg          <- Original (unchanged)
   photo_signed.jpg   <- Copy of original
   photo_signed.jpg.vouch <- Sidecar with the two signatures (JSON)
   photo_signed.jpg.mldsa-key <- Your second public key

🔒 SIDECAR CONTAINS:
   - Signer's DID (decentralized identifier)
   - Ed25519 signature and ML-DSA signature
   - SHA-256 hash of image
   - Timestamp
   - Claim type (captured/signed/shared)
""")
