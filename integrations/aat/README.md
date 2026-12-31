# AAT <-> Vouch Protocol interop

**Attenuating Authorization Tokens** ([`draft-niyikiza-oauth-attenuating-agent-tokens-02`](https://datatracker.ietf.org/doc/html/draft-niyikiza-oauth-attenuating-agent-tokens-02))
are JWS-based delegation tokens for AI agents, profiling RFC 9396 Rich
Authorization Requests. Any holder can derive a narrower token offline, and the
enforcement point verifies the chain and Proof-of-Possession JWT against
configured trust anchors with no network round trip.

This folder provides two layers:

1. **IETF AAT `-02` JWS verifier and Vouch Protocol bridge (zero `tenuo`
   dependency):**
   - [`aat_jws.py`](aat_jws.py): independent Python implementation of AAT `-02`
     minting, offline derivation, PoP signing, and complete Section 8
     verification using `cryptography` and Vouch Protocol's `vouch.crypto.jcs`.
   - [`aat_jws_bridge.py`](aat_jws_bridge.py): composes verified AAT `-02`
     chains with Vouch Protocol's job cards (`vouch.job`) so parallel AAT `-02`
     leaf workers share one locked call/distinct/spend allowance, support
     ask-first approvals, and stop immediately on one owner-signed `sign_stop`.
   - [`credential_link.py`](credential_link.py): attaches a digest-only
     `authorizedBy` link (`scheme: "aat-02"`, `jti`, `chainRoot`, `rootHash`,
     `leafHash`, `popJti`, `argsDigest`) onto signed Vouch Protocol credentials.
   - [`run_aat02_vectors.py`](run_aat02_vectors.py) and
     [`results/aat-02-results.json`](results/aat-02-results.json): passes
     **229 / 229** official AAT `-02` JWS test vectors with **175 / 175**
     exact Section 8 steps (`SHA-256: b7a42e9dfdce7fbc1f623670bf060f90e6d6b25f64384cbab1bd79363e82209b`).
2. **Legacy CBOR / `tenuo` adapter (`aat_chain.py`, `aat_to_shield.py`):**
   - Preserved for backwards compatibility with CBOR warrant chains built with
     `tenuo` and loaded lazily so AAT `-02` JWS requires no `tenuo` install.

## Run the AAT `-02` tests

From the repository root (no `tenuo` installation needed):

```bash
python3 -m pytest integrations/aat/tests/test_aat02_jws.py -v
```

The tests run all 229 official IETF AAT `-02` JWS vectors from the copy in
[`vectors/`](vectors/) (Apache-2.0, from the Tenuo repository; see
[`vectors/NOTICE.md`](vectors/NOTICE.md)). To write the results file again:

```bash
gunzip -c integrations/aat/vectors/aat-jws-vectors.json.gz > /tmp/aat-jws-vectors.json
python3 integrations/aat/run_aat02_vectors.py \
  --suite /tmp/aat-jws-vectors.json \
  --output integrations/aat/results/aat-02-results.json
```

A proof of possession (PoP) is accepted once. `AatVouchBridge` refuses a
replayed PoP by default (`VerificationPolicy.track_pop_jti` is on). It keeps
each PoP's `jti` only while that PoP could still be accepted, up to 100,000 at
once (`PopReplayStore(max_entries=...)`), 10,000 for all the tokens made
from one root token (`max_per_tree=...`) and 1,000 for one holder key
(`max_per_holder=...`); when that many are still live, it refuses a new PoP
rather than forget one. So one worker that sends PoPs as fast as it can is
refused on its own, and a delegator that hands tokens to many fresh keys
never gets past its root token's share.

A bridge pins one root token, so all its workers share that root's share. With
the default 30-second PoP window, 10,000 PoPs is about 330 calls a second for
one root. A busier job raises it: `AatVouchBridge(..., replay_store=PopReplayStore(max_per_tree=50_000))`.
When a share is full, the call is refused with `aat_pop_share_full`. That is
no replay: the reason says which share is full and which setting raises it,
and a new PoP goes through within about two PoP windows (about a minute), as
the older ones expire. A replayed PoP is refused with `aat_step_7i`. To call `verify_presentation`
yourself, pass `replay_store=PopReplayStore()`: with no store, every call is
refused at step 7i.

The store lives in the program's memory. A restart, or a second worker
process, starts with an empty one, so a PoP used before could be accepted once
more there. Share one by giving every bridge the same `PopReplayStore` in one
process, or by sending all calls through one process that holds it.

## Quick example: AAT `-02` + Vouch Protocol shared allowance and stop

```python
import json, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from integrations.aat import (
    AatVouchBridge,
    TrustAnchor,
    VerificationParams,
    VerificationPolicy,
    derive_token,
    ed25519_public_jwk,
    mint_root_token,
    sign_pop_jwt,
)

now = int(time.time())
root_priv = Ed25519PrivateKey.generate()
lead_priv = Ed25519PrivateKey.generate()
worker_priv = Ed25519PrivateKey.generate()

iss = "https://auth.example.com"
anchor = TrustAnchor(iss=iss, jwk=ed25519_public_jwk(root_priv))

root = mint_root_token(
    root_priv,
    iss=iss,
    holder_jwk=ed25519_public_jwk(lead_priv),
    tools={"crm_lookup": {"customer_id": {"constraint_type": "wildcard"}}},
    iat=now - 10,
    exp=now + 3600,
    del_max_depth=2,
    aud="https://tools.example.com",
)
leaf = derive_token(
    root,
    lead_priv,
    holder_jwk=ed25519_public_jwk(worker_priv),
    tools={"crm_lookup": {"customer_id": {"constraint_type": "wildcard"}}},
    iat=now - 5,
    exp=now + 1800,
    del_max_depth=1,
)

# Verify the root token against trust_anchors and pin one shared Vouch Protocol
# job card to it. Multiple derived leaf workers share the same 20-lookup pool.
bridge = AatVouchBridge.from_root_token(
    root,
    trust_anchors=[anchor],
    job_body={
        "title": "Shared 20-lookup pool across AAT workers",
        "endsIn": 3600,
        "lines": [{"action": "crm_lookup", "different": "customer_id", "max": 20}],
    },
    params=VerificationParams(audience="https://tools.example.com"),
    policy=VerificationPolicy(require_chain_aud=True, track_pop_jti=True),
    now=now,
)

args = {"customer_id": "cust-1"}
pop = sign_pop_jwt(leaf, worker_priv, tool="crm_lookup", args=args, iat=now)
decision = bridge.authorize(
    [root, leaf],
    pop,
    tool="crm_lookup",
    args_json=json.dumps(args),
    now=now,
    issue_vouch_credential=True,
)
assert decision.allowed

# One stop halts every AAT leaf worker immediately, without waiting for exp.
bridge.stop()
```

## Legacy CBOR / `tenuo` adapter

If you need the earlier CBOR warrant adapter (`AatGate`, `verify_chain_file`,
`vouch-mcp-signer --aat-chain`):

```bash
pip install tenuo
python3 -m pytest integrations/aat/tests/test_aat_interop.py integrations/aat/tests/test_aat_root_pin.py -q
```

See [`INTEROP-NOTES.md`](../../INTEROP-NOTES.md) for implementer notes on
AAT `-02` and [`docs/interop/aat-crosswalk.md`](../../docs/interop/aat-crosswalk.md)
for the side-by-side comparison with Vouch Protocol.
