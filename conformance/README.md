# Conformance issuer setup

The verified conformance badge is a signed Vouch Credential, minted by
`scripts/mint_conformance_credential.py` and chained to the project root
authority. It mirrors the verified-contributor badge exactly:

| Contributor | Conformance |
|---|---|
| `scripts/mint_contributor_credential.py` | `scripts/mint_conformance_credential.py` |
| `.github/workflows/verified-contributor.yml` | `.github/workflows/verified-conformance.yml` |
| `did:web:vouch-protocol.org:contributors` | `did:web:vouch-protocol.org:conformance` |
| `contributors/delegation.json` | `conformance/delegation.json` |
| `website/public/contributors/did.json` | `website/public/conformance/did.json` |

## One-time setup (your steps)

1. **Generate the conformance issuer keypair.**
   ```
   python -c "from vouch import keys; kp = keys.generate_identity('vouch-protocol.org:conformance'); print('PRIVATE:', kp.private_key_jwk); print('PUBLIC:', kp.public_key_jwk)"
   ```

2. **Add the GitHub repository secret** (Settings, Secrets and variables, Actions):
   - `VOUCH_CONFORMANCE_PRIVATE_KEY` = the private key JWK (the PRIVATE line above)

   The issuer DID is not a secret. The mint script reads it off
   `conformance/delegation.json`, the grant it signs under.

3. **Publish the issuer public key.** Put the public JWK `x` value into
   `website/public/conformance/did.json` (replace `REPLACE_WITH_...`). On deploy
   this resolves at `https://vouch-protocol.org/conformance/did.json`, which is
   how anyone re-verifies a badge. Badges issued before the move to .org name
   `did:web:vouch-protocol.com:conformance`, whose document (the same keys) is
   kept at `website/public/.well-known/com/conformance/did.json` and answered at
   `https://vouch-protocol.com/conformance/did.json`.

4. **Create the root delegation** `conformance/delegation.json`: the root
   signs it, together with the contributor and adopter grants, with
   `python scripts/remint_root_grants.py` (see `scripts/README.md`). It names
   the conformance issuer DID as its delegatee, so every minted badge chains
   back to root.

5. **Post-quantum: make the badge hybrid.** Generate a persistent
   ML-DSA-44 issuer keypair, keeping the secret AND public from the SAME run
   (they are a matched pair):
   ```
   python -c "import base64; from vouch.crypto import data_integrity_hybrid, multikey; pub, sec = data_integrity_hybrid.generate_mldsa_keypair(); print('SECRET_B64:', base64.b64encode(sec).decode()); print('PUBLIC_MULTIKEY:', multikey.encode_mldsa_public(pub))"
   ```
   Then:
   - add `VOUCH_CONFORMANCE_MLDSA_SECRET` = the `SECRET_B64` value (GitHub secret),
   - put the `PUBLIC_MULTIKEY` into `website/public/conformance/did.json` at
     `#key-2` (replace `REPLACE_WITH_THE_MLDSA_PUBLIC_MULTIKEY`).

   The badge then carries the post-quantum proof set, an `eddsa-jcs-2022`
   proof and an `mldsa44-jcs-2024` proof (L3-grade). Once `did.json` lists
   `#key-2` the secret is required: without it the minting script refuses,
   because a verifier would refuse a badge with the Ed25519 proof alone. The
   script works out the public key from the secret and refuses to sign if it
   is not the key `did.json` lists at `#key-2`. ML-DSA-44 runs in the
   Vouch Protocol core, so nothing more needs installing.

The `verified-conformance.yml` workflow is a safe no-op until the secrets are
set, so committing the placeholders is harmless.

## Robotics

The robotics profile uses the **same issuer** and the **same mint script** with
`--profile robotics`, so no extra setup is needed. A robotics badge is issued
once the robotics conformance check lands in `vouch/conformance.py`. If you ever
want a fully separate robotics issuer DID, copy this folder to
`conformance-robotics/` and repeat the four steps with a robotics keypair.
