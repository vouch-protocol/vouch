"""
Example: Sign a Vouch Protocol credential (a W3C VC with a Data Integrity proof).

The credential travels in the HTTP request body with content-type
application/vc+vouch and verifies with Verifier.verify() (see
02a_verify_credential.py).

The credential is human-readable JSON. The Data Integrity proof attaches as a
sibling object: no JOSE, no Base64-wrapped opaque payload.
"""

import json

import vouch


def main() -> None:
    # 1. Create a fresh agent identity. It is a did:key, so there is no DID
    # document to host. In production you would load a key that was provisioned
    # ahead of time, see 02_key_generation.py.
    agent = vouch.Agent(persist=False)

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

    # 4. The credential's `proof` object is the Data Integrity proof.
    print("\nProof structure:")
    proof = credential["proof"]
    print(f" type:               {proof['type']}")
    print(f" cryptosuite:        {proof['cryptosuite']}")
    print(f" verificationMethod: {proof['verificationMethod']}")
    print(f" proofValue length:  {len(proof['proofValue'])} chars (base58btc)")

    # 5. Send to your API. Suggested transport:
    #  POST /api/resource HTTP/1.1
    #  Content-Type: application/vc+vouch
    #  <credential JSON as the body>
    #
    # The verifier extracts the credential from the body, validates the Data
    # Integrity proof, checks the validity window, and returns a
    # CredentialPassport. See 02a_verify_credential.py.


if __name__ == "__main__":
    main()
