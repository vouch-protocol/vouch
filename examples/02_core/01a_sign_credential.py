"""
Example: Sign a Vouch Protocol credential (a W3C VC with Data Integrity proofs).

The credential travels in the Vouch-Credential HTTP header and verifies with
Verifier.verify() (see 02a_verify_credential.py).

The credential is human-readable JSON. The Data Integrity proofs attach as a
sibling list: no JOSE, no Base64-wrapped opaque payload.
"""

import json

import vouch


def main() -> None:
    # 1. Create a fresh agent identity. It is a did:key, so there is no DID
    # document to host. In production you would load a key that was provisioned
    # ahead of time, see 02_key_generation.py.
    agent = vouch.AgentIdentity(persist=False)

    # 2. Construct the intent. action, target, and resource are required
    # (Specification section 5.4.1). The resource binding prevents
    # confused-deputy attacks: the credential proves the agent is
    # authorized for THIS resource, not a different one.
    intent = {
        "action": "read_patient_record",
        "target": "patient:12345",
        "resource": "https://ehr.example.com/api/v1/patients/12345",
    }

    # 3. Issue the credential. Returns a dict you can JSON-serialize.
    credential = agent.sign(
        intent,
        valid_seconds=300,  # 5-minute validity, the default
        reputation_score=87,  # Optional, [0, 100]
    )

    print("Issued Vouch Protocol credential:")
    print(json.dumps(credential, indent=2))

    # 4. The credential's `proof` is a list of two Data Integrity proofs:
    # Ed25519 (eddsa-jcs-2022) and post-quantum ML-DSA (mldsa44-jcs-2024).
    print("\nProof structure:")
    for proof in credential["proof"]:
        print(f" type:               {proof['type']}")
        print(f" cryptosuite:        {proof['cryptosuite']}")
        print(f" verificationMethod: {proof['verificationMethod']}")
        print(f" proofValue length:  {len(proof['proofValue'])} chars")

    # 5. Send to your API. Transport:
    #  POST /api/resource HTTP/1.1
    #  Vouch-Credential: <credential JSON, exactly as issued>
    #
    # The verifier reads the credential from the header, validates the Data
    # Integrity proof, checks the validity window, and returns a
    # CredentialPassport. See 02a_verify_credential.py.


if __name__ == "__main__":
    main()
