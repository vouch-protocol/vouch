"""
FastAPI Gatekeeper Example - Verify incoming agent requests.

This example demonstrates how to protect API endpoints by verifying a Vouch Protocol
credential sent in the Vouch-Credential header.

Try it:
  1. Make a key and a signed credential (an in-memory did:key identity):
       import json, vouch
       agent = vouch.AgentIdentity(persist=False)
       print("PUBKEY:", agent.public_key_jwk)
       print("CRED:", json.dumps(agent.sign(action="read", target="inbox",
             resource="https://example.com/api/inbox")))
  2. python fastapi_server.py '<PUBKEY>'   (the key is optional: a did:key issuer needs none)
  3. curl -X POST localhost:8000/api/resource -H "Vouch-Credential: <CRED>"
"""

from fastapi import FastAPI, Header, HTTPException
from typing import Annotated, List, Optional
import os
import sys

import vouch


app = FastAPI(
    title="Vouch Protocol Protected API",
    description="Example API protected with Vouch Protocol credential verification",
)

# A known public key gives offline verification. Without one, the issuer's key
# is found from its DID: a did:key carries it, a did:web publishes it.
# In production, pin keys in vouch-policy.json (trust.keys) and use the guard,
# as fastapi_credential_gate.py does.
TRUSTED_PUBLIC_KEY = sys.argv[1] if len(sys.argv) > 1 else None


def verify_header(sent: Optional[List[str]]):
    """Verify the credential from the header, or raise the right HTTP error.

    ``sent`` holds the header's value once for each time the request sends it."""
    if not sent or not any(sent):
        raise HTTPException(status_code=400, detail="Missing Vouch-Credential header")
    if len(sent) > 1:
        raise HTTPException(status_code=400, detail="Send the Vouch-Credential header once")
    vouch_credential = sent[0]

    # A credential is accepted once per verifier, so a replayed one is refused.
    is_valid, passport = vouch.verify(vouch_credential, public_key=TRUSTED_PUBLIC_KEY)

    if not is_valid or not passport:
        raise HTTPException(status_code=401, detail="Invalid or expired Vouch Protocol credential")
    return passport


@app.post("/api/resource")
async def protected_resource(
    vouch_credential: Annotated[Optional[List[str]], Header(alias="Vouch-Credential")] = None,
):
    """
    Protected endpoint requiring a valid Vouch Protocol credential.

    The agent must include a Vouch-Credential header holding the credential JSON.
    """
    passport = verify_header(vouch_credential)

    return {
        "status": "Verified",
        "agent": passport.sub,
        "issuer": passport.issuer,
        "intent": passport.intent,
    }


@app.post("/agent/connect")
async def agent_connect(
    vouch_credential: Annotated[Optional[List[str]], Header(alias="Vouch-Credential")] = None,
):
    """Agent connection endpoint."""
    passport = verify_header(vouch_credential)

    return {"status": "Connected", "agent": passport.sub, "credential_id": passport.credential_id}


@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "vouch_enabled": True}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)
