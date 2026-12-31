# Vouch Protocol A2A Extension (v1)

- **Extension URI:** `https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md`
- **Extension Type:** Profile (additive metadata and Agent Card binding; no new RPC methods and no core enum changes)
- **A2A Target:** `v1.0` (backward-compatible with `v0.3`)
- **Status:** Independent Extension (v1)
- **License:** Apache License 2.0
- **Reference Implementation:** [Vouch Protocol](https://github.com/vouch-protocol/vouch) (`vouch.integrations.a2a`, `vouch.guard.a2a`, `vouch.job`, plus shared Rust core `vouch-core` and SDKs for Python, TypeScript, Go, Rust, JVM, .NET, C++, and Swift)
- **Conformance Vectors:** [`test-vectors/`](../../test-vectors/) (RFC 8785 JCS, issuance, delegation attenuation, authority state, replay keys, and job cards)

## 1. Purpose and Scope

The Agent2Agent (A2A) protocol defines how agents discover each other via Agent Cards and exchange tasks and messages. On its own, an A2A Agent Card does not cryptographically prove which organization or owner stands behind the agent, and a delegated multi-hop A2A task does not carry an offline-verifiable, narrowing-only authority chain or shared spend and call caps.

This extension layers Vouch Protocol onto A2A in two additive places without changing any core A2A data structures, task states, or RPC methods:

1. **Signed Agent Cards:** binds an A2A Agent Card (including its declared endpoints and `capabilities.extensions`) to a signed Vouch Protocol credential (`vouchCredential`) using an RFC 8785 JCS digest (`cardDigest`).
2. **Delegated Task and Message Authority:** carries a signed Vouch Protocol call envelope (`action`, `arguments`, and signed `credential` chained to an owner-signed job card or attenuated grant chain) in `Message.metadata["https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md"]`.

Removing the extension fields leaves a completely valid base A2A Agent Card and base A2A Message.

**What this extension proves:**
- Which key and DID signed the Agent Card or task call, and whether it traces back to a configured trusted root.
- That the Agent Card has not been edited after signing (`cardDigest`), and that every callable endpoint in the card belongs to the signer or its grant.
- That no delegated hop widened the actions, targets, resources, budgets, or expiry it was given.
- That parallel delegated agents under one job card share one enforced call, distinct-item, or spend limit, and halt together when the owner signs a stop.

**What this extension does not prove:**
- It does not judge whether an agent's reasoning matches a loose natural-language prompt. It enforces explicit, signed limits and produces verifiable evidence of who authorized each step.

## 2. Extension Declaration (Agent Card)

An A2A agent that supports this extension MUST declare it in `capabilities.extensions` using the URI `https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md`.

```json
{
  "name": "BillingAgent",
  "version": "1.0.0",
  "supportedInterfaces": [
    {
      "url": "https://agents.acme.com/billing",
      "protocolBinding": "JSONRPC"
    }
  ],
  "capabilities": {
    "extensions": [
      {
        "uri": "https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md",
        "description": "Signed Agent Card binding, attenuated delegation chains, and shared job-card limits via Vouch Protocol.",
        "required": false,
        "params": {
          "cryptosuites": ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
        }
      }
    ]
  },
  "vouchCredential": {
    "type": ["VerifiableCredential", "VouchCredential"],
    "issuer": "did:web:agents.acme.com",
    "credentialSubject": {
      "intent": {
        "action": "operate",
        "target": "https://agents.acme.com/billing",
        "resource": "a2a:agent-card",
        "cardDigest": "sha256:<64-lowercase-hex-chars>"
      }
    },
    "proof": [
      { "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022" },
      { "type": "DataIntegrityProof", "cryptosuite": "mldsa44-jcs-2024" }
    ]
  }
}
```

### 2.1 Activation Header

Per A2A extension rules, clients opt in to this extension by including the URI in the `A2A-Extensions` header (A2A v1.0) or `X-A2A-Extensions` header (A2A v0.3):

```http
A2A-Extensions: https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md
```

If an Agent Card sets `"required": true` for this extension and a client omits the activation header or omits a valid signed call envelope on a protected task, the server MUST fail closed and refuse the request.

## 3. Agent Card Signing and Verification Rules

### 3.1 Canonical Card Digest (`cardDigest`)

To compute `cardDigest`:
1. Copy the Agent Card JSON object and remove the top-level `vouchCredential` member if present. All other fields, including `capabilities.extensions`, `supportedInterfaces`, and `skills`, MUST remain included.
2. Canonicalize the remaining JSON object according to RFC 8785 (JSON Canonicalization Scheme, JCS) to UTF-8 bytes.
3. Compute the lowercase hex SHA-256 digest and format it as `sha256:<64-lowercase-hex-chars>`.

### 3.2 Credential Binding

The `vouchCredential` attached to the Agent Card MUST satisfy all of the following:
- `intent.action` MUST equal `"operate"`.
- `intent.resource` MUST equal `"a2a:agent-card"`.
- `intent.target` MUST equal the card's primary URL (`url` on A2A v0.3 cards, or `supportedInterfaces[0].url` on A2A v1.0 cards).
- `intent.cardDigest` MUST match the recomputed `cardDigest` of the card. Any modification to the card after signing (including altering `skills`, `supportedInterfaces`, or `capabilities.extensions`) MUST cause verification to fail.
- Every callable endpoint in the card (`url`, `supportedInterfaces[*].url`, `additionalInterfaces[*].url`, and any custom address fields) MUST be a plain `https://` address (or `http://localhost` for local testing) owned by the signer's `did:web` host, listed in a trusted root grant's `target`, or explicitly trusted by receiver policy.
- The credential carries two proofs by default, `eddsa-jcs-2022` (Ed25519) and `mldsa44-jcs-2024` (ML-DSA-44), and both MUST verify. A receiver MAY accept the Ed25519 proof alone only when its own policy says so.

## 4. Per-Message Delegated Authority and Shared Job Limits

When Agent A sends a task or message to Agent B on behalf of an owner or upstream agent, Agent A attaches the signed Vouch Protocol call envelope (`action`, `arguments`, and `credential`) directly inside `Message.metadata` keyed by the extension URI.

For job-card calls, `credential.credentialSubject.intent.resource` MUST use the privacy-preserving digest form `job:<card_id>/sha256:<64-lowercase-hex-chars>`, where `<64-lowercase-hex-chars>` is `SHA-256(JCS(arguments))` (never cleartext JSON in `intent.resource`):

```json
{
  "role": "user",
  "parts": [
    { "kind": "text", "text": "Look up customer C42" }
  ],
  "metadata": {
    "https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md": {
      "action": "look_up_customer",
      "arguments": {
        "customer_id": "C42"
      },
      "credential": {
        "type": ["VerifiableCredential", "VouchCredential"],
        "issuer": "did:key:z6Mk...",
        "credentialSubject": {
          "intent": {
            "action": "look_up_customer",
            "target": "https://agents.acme.com/billing",
            "resource": "job:<card_id>/sha256:<64-lowercase-hex-chars>"
          }
        },
        "proof": {
          "type": "DataIntegrityProof",
          "cryptosuite": "eddsa-jcs-2022"
        }
      }
    }
  }
}
```

### 4.1 Receiver Verification Rules

Upon receiving an A2A message carrying `metadata["https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md"]`:

1. **Signature and Chain Check:** verify `credential` and every parent grant in its delegation chain up to a configured trusted root (`Rules(roots=[...])`). The owner's job card carries both proofs, and the receiver checks them with the owner's two pinned keys. A helper is made while the job runs, so its call carries the Ed25519 proof alone and counts only under that card. Every hop MUST stay within the grant above it and never widen its actions, target, resource scope, limits, or validity window.
2. **Action and Argument Digest Binding:** verify that `action` equals `credential.credentialSubject.intent.action` and that `SHA-256(JCS(arguments))` matches the `sha256:<hex>` suffix in `credential.credentialSubject.intent.resource`.
3. **Replay Protection:** enforce single-use replay tracking on call credentials (unlike published Agent Cards, which may be verified repeatedly by many peers).
4. **Shared Job-Card Limits and Stop (Optional):** when the delegation root is a Vouch Protocol job card, evaluate the call against the shared `JobStore` (`MemoryJobStore` or `FileJobStore`). Parallel A2A workers under the same job card share one locked call, distinct-item, or spend cap, return `job_ask` for owner approval bound to `job.callDigest`, and halt immediately (`job_stopped`) once the owner signs a stop.
5. **Fail Closed:** missing, malformed, expired, widened, replayed, or stopped credentials MUST be refused before executing the task handler.

## 5. Runnable Python Example

Install Vouch Protocol (`pip install vouch-protocol`) and run both halves (Agent Card verification + delegated A2A message check under a shared job card):

```python
from vouch import AgentIdentity, Guard
from vouch.guard.a2a import check_agent_card
from vouch.integrations.a2a import sign_agent_card
from vouch.job import MemoryJobStore, sign_stop
from vouch.policy import Policy, Rules
from vouch.replay import MemoryReplayStore

EXTENSION_URI = "https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md"
AGENT_URL = "https://agents.acme.com/billing"

# 1. Sign and verify an A2A v1.0 Agent Card declaring this extension.
# Each identity holds two keys, Ed25519 and ML-DSA, and signs with both.
org = AgentIdentity(domain="acme.com", persist=False)
agent = AgentIdentity(domain="agents.acme.com", persist=False)


def both_keys(identity):
    """The two public keys a receiver pins for one identity in trust.keys."""
    signer = identity.signer
    return {
        "ed25519": signer.get_public_key_multikey(),
        "mldsa": signer.public_key_mldsa_multikey(),
    }


operate_grant = org.signer.sign(
    intent={
        "action": "operate",
        "target": AGENT_URL,
        "resource": "a2a:agent-card",
        "delegatee": agent.did,
    }
)

agent_card = {
    "name": "BillingAgent",
    "version": "1.0.0",
    "supportedInterfaces": [
        {"url": AGENT_URL, "protocolBinding": "JSONRPC"},
    ],
    "capabilities": {
        "extensions": [
            {
                "uri": EXTENSION_URI,
                "description": "Vouch Protocol card binding and delegated call authority.",
                "required": False,
                "params": {"cryptosuites": ["eddsa-jcs-2022", "mldsa44-jcs-2024"]},
            }
        ]
    },
}

signed_card = sign_agent_card(agent.signer, agent_card, parent_credential=operate_grant)

card_guard = Guard(
    Policy.from_dict(
        {
            "version": 1,
            "trust": {
                "roots": [org.did],
                "keys": {
                    org.did: both_keys(org),
                    agent.did: both_keys(agent),
                },
            },
            "rules": [
                {
                    "did": "*",
                    "allow": [
                        {"action": "operate", "target": "*", "resource": "a2a:agent-card"}
                    ],
                }
            ],
        },
        env={},
    ),
    replay_store=MemoryReplayStore(),
)
assert check_agent_card(card_guard, signed_card).allowed is True

# Tampering with capabilities.extensions breaks cardDigest and fails closed.
tampered_card = dict(signed_card)
tampered_card["capabilities"] = {"extensions": []}
assert check_agent_card(card_guard, tampered_card).allowed is False

# 2. Send a delegated A2A message carrying a signed job-card call envelope in metadata.
owner = AgentIdentity(persist=False)
lead = AgentIdentity(persist=False)
store = MemoryJobStore()

card = owner.job_card(
    "Customer lookup job",
    to=lead.did,
    tools=[{"name": "look_up_customer", "arguments": ["customer_id"]}],
    limits="limited:\n  - look_up_customer: { max: 2 }\n",
    target=AGENT_URL,
    approve=lambda screen, body: True,
    store=store,
)
worker = lead.helper(actions=["look_up_customer"], parent_credential=card)

task_guard = Guard(
    Rules(
        target=AGENT_URL,
        trust={"roots": [owner.did], "keys": {owner.did: both_keys(owner)}},
    ).allow("look_up_customer", resource="job:*/*"),
    job_store=store,
)

last_message = None
for cid in ("C1", "C2"):
    signed_call = worker.sign_call("look_up_customer", customer_id=cid, target=AGENT_URL)
    a2a_message = {
        "role": "user",
        "parts": [{"kind": "text", "text": f"Look up {cid}"}],
        "metadata": {EXTENSION_URI: signed_call},
    }
    last_message = a2a_message
    assert task_guard.check_call(a2a_message["metadata"][EXTENSION_URI]).allowed is True

# 3rd call exceeds the shared limit of 2.
third_call = worker.sign_call("look_up_customer", customer_id="C3", target=AGENT_URL)
third_decision = task_guard.check_call(third_call)
assert third_decision.allowed is False
assert third_decision.code == "job_full"

# One owner-signed stop halts the lead and every helper immediately.
store.stop(stop=sign_stop(owner, card), card=card)
stopped_decision = task_guard.check_call(
    worker.sign_call("look_up_customer", customer_id="C4", target=AGENT_URL)
)
assert stopped_decision.allowed is False
assert stopped_decision.code == "job_stopped"
```

## 6. Interoperability with IETF AAT `-02`

When upstream agents authenticate with IETF Attenuating Authorization Tokens (`draft-niyikiza-oauth-attenuating-agent-tokens-02`), the receiving A2A agent can verify the AAT `-02` JWS chain and Proof-of-Possession JWT and bind it directly into a Vouch Protocol job card using [`AatVouchBridge`](../../integrations/aat/aat_jws_bridge.py) (which passes 229/229 official AAT `-02` vectors and 175/175 Section 8 denial steps). See [`docs/interop/aat-crosswalk.md`](aat-crosswalk.md).
