"""
Example: Verify a Vouch Protocol credential (a W3C VC with a Data Integrity proof).

Mirrors 01a_sign_credential.py for the verifier side. Demonstrates:
1. Verification with the issuer's public key.
2. Tamper detection.
3. Reading the CredentialPassport (issuer, intent, validity).
4. Other key formats the same call accepts.
"""

import copy

import vouch
from vouch import Verifier


def main() -> None:
    # Setup: an issuer, and the verifier-side copy of its public key. For a
    # did:key issuer the key is inside the DID, so a verifier needs no copy.
    # We pass the key anyway to show offline verification with a key you hold.
    issuer = vouch.AgentIdentity(persist=False)
    public_key = issuer.public_key_jwk

    def issue() -> dict:
        return issuer.sign(
            intent={
                "action": "read_patient_record",
                "target": "patient:12345",
                "resource": "https://ehr.example.com/api/v1/patients/12345",
            },
            reputation_score=87,
        )

    # A credential is accepted once per verifier (replay protection), so each
    # case below verifies its own fresh credential.

    # ------------------------------------------------------------------
    # Case 1: Valid credential -> verification succeeds, returns a passport.
    # ------------------------------------------------------------------
    is_valid, passport = Verifier.verify(issue(), public_key=public_key)

    print(f"Case 1 (untampered): valid={is_valid}")
    if passport:
        print(f" issuer:     {passport.issuer}")
        print(f" subject:    {passport.sub}")
        print(f" validUntil: {passport.valid_until}")
        print(f" intent:     {passport.intent}")
        print(f" reputation: {passport.reputation_score}")
        print(f" chain:      {len(passport.delegation_chain)} link(s)")

    # ------------------------------------------------------------------
    # Case 2: Tampered credential -> verification fails, no passport.
    # ------------------------------------------------------------------
    tampered = copy.deepcopy(issue())
    tampered["credentialSubject"]["intent"]["resource"] = "https://attacker.example.com/api/users"

    outcome = Verifier.verify(tampered, public_key=public_key)
    print(f"\nCase 2 (tampered):  valid={outcome[0]} (reason: {outcome.reason})")
    print(
        " The proof binds the entire credential, including the resource URL."
        " A single-byte change anywhere in the canonical form breaks"
        " verification."
    )

    # ------------------------------------------------------------------
    # Case 3: A Multikey-format public key also works.
    # verify() accepts an Ed25519PublicKey, a multibase-encoded Multikey
    # string, or a JWK string.
    # ------------------------------------------------------------------
    multikey = issuer.signer.get_public_key_multikey()
    is_valid, _ = Verifier.verify(issue(), public_key=multikey)
    print(f"\nCase 3 (Multikey):  valid={is_valid}")
    print(f" Multikey:  {multikey[:20]}... (z-prefixed base58btc)")

    # ------------------------------------------------------------------
    # Case 4: No key passed. A did:key issuer is verified from its DID once
    # the verifier names that DID (anyone can make a did:key, so one nobody
    # named is refused).
    # ------------------------------------------------------------------
    unnamed = vouch.verify(issue())
    print(f"\nCase 4 (did:key nobody named): valid={unnamed.valid} ({unnamed.reason})")
    is_valid, _ = vouch.verify(issue(), trusted_root=[issuer.did])
    print(f"Case 4 (key from the named did:key): valid={is_valid}")


if __name__ == "__main__":
    main()
