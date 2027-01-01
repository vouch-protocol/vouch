"""
FastAPI route guard - reject unsigned agent requests in one line.

A route runs only when the request carries a Vouch Credential for exactly this
call: from an issuer the policy trusts, naming this route's action, this
service as its target, and this request (its URL, and for POST, PUT and PATCH its
body) as its resource. Each credential is accepted once.

Run & verify:
  1. Write vouch-policy.json next to this file:
       {"version": 1, "target": "inbox",
        "trust": {"keys": {"<agent DID>": "<agent Multikey>"}},
        "rules": [{"did": "*", "allow": [{"action": "read", "resource": "**"}]}]}
  2. uvicorn fastapi_credential_gate:app --port 8000
  3. Sign the request on the agent side:
       import json, vouch
       from vouch.guard import http_resource
       resource = http_resource("POST", "http://localhost:8000/api/resource", b"")
       cred = agent.sign(action="read", target="inbox", resource=resource)
     curl -X POST localhost:8000/api/resource -H "Vouch-Credential: <cred JSON>"   # 200
     curl -X POST localhost:8000/api/resource                                      # 401
  4. Too large for a header (many servers stop at 8 KB)? Send it in the JSON body:
       url, body = "http://localhost:8000/api/resource", {"note": "hi"}
       cred = agent.sign(action="read", target="inbox",
                         resource=http_resource("POST", url, body))
       requests.post(url, json={**body, "vouchProtocol": {"credential": cred}})     # 200
     (On a route with resource=, write body_credential=True for this.)
"""

from typing import Annotated, Any

from fastapi import Depends, FastAPI

from vouch.guard.fastapi import RouteGuard

app = FastAPI(title="Vouch Protocol route guard")

# One guard per app, from vouch-policy.json (or the file VOUCH_POLICY names).
route_guard = RouteGuard()


@app.post("/api/resource")
async def protected_resource(passport: Annotated[Any, Depends(route_guard(action="read"))]):
    """Runs only for a credential signed for exactly this request."""
    return {"status": "verified", "agent": passport.sub, "intent": passport.intent}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)
