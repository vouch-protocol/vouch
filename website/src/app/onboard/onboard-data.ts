/**
 * Six-step adoption path from the Vouch Protocol paper, section 12.2.
 *
 * This data drives the /onboard stepper page. Each step mirrors a step in
 * the `vouch onboard` CLI wizard (see vouch/onboard.py and
 * docs/onboarding-wizard-spec.md). The command shown is the literal CLI
 * invocation; the preview is a snapshot of the artifact the wizard would
 * write at that step for a representative input.
 */

export interface OnboardStep {
  /** URL anchor and stepper id. */
  id: string;
  /** Step number (1 to 6). */
  num: number;
  /** Short heading shown in the stepper rail. */
  short: string;
  /** Full title shown on the step page. */
  title: string;
  /** One-paragraph explanation of what this step does and why. */
  blurb: string;
  /** Exact shell invocation that performs this step. */
  command: string;
  /** Filename the wizard writes for this step (relative to out-dir). */
  artifact: string;
  /** Language hint for the preview code block. */
  previewLanguage: string;
  /** Preview of the artifact the wizard would write. */
  preview: string;
  /** Estimated time to complete this step. */
  eta: string;
}

export const ONBOARD_STEPS: OnboardStep[] = [
  {
    id: 'identity',
    num: 1,
    short: 'Identity',
    title: 'Generate the issuer DID',
    blurb:
      'The wizard generates an Ed25519 keypair, derives a did:web identifier from your domain, and writes a standards-aligned DID Document. You publish the document at /.well-known/did.json on the domain you chose; everything downstream resolves the issuer through that path.\n\nTRY IT LOCALLY FIRST: pass --domain localhost. The wizard still emits a valid keypair and a did.json, but you do not publish it. The key is saved in ~/.vouch/keys, so the signer in later steps can sign as that identity, and you can try the wizard before owning a domain.\n\nPOST-QUANTUM: add --post-quantum to sign with both proofs. The did.json then also lists the post-quantum key as #key-2, and the sidecar command the wizard prints carries --hybrid. Without the flag, did.json lists the Ed25519 key only.',
    command:
      'vouch onboard --domain agent.acme.example --tier standard --lang python',
    artifact: 'did.json',
    previewLanguage: 'json',
    preview: `{
  "@context": [
    "https://www.w3.org/ns/did/v1",
    "https://w3id.org/security/suites/jws-2020/v1"
  ],
  "id": "did:web:agent.acme.example",
  "verificationMethod": [
    {
      "id": "did:web:agent.acme.example#key-1",
      "type": "JsonWebKey2020",
      "controller": "did:web:agent.acme.example",
      "publicKeyJwk": {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": "<base64url public key>"
      }
    }
  ],
  "authentication": ["did:web:agent.acme.example#key-1"],
  "assertionMethod": ["did:web:agent.acme.example#key-1"]
}`,
    eta: '2 minutes',
  },
  {
    id: 'tier',
    num: 2,
    short: 'Tier',
    title: 'Choose a Sidecar tier',
    blurb:
      'Edge runs the signer in-process for the lowest latency; Standard runs a colocated sidecar with KMS-backed keys for multi-agent deployments; Regulated runs the sidecar in a separate VPC with HSM-backed keys and a mandatory heartbeat quorum of three. The wizard records your choice and adjusts later steps to match.\n\nTRY IT LOCALLY FIRST: pick Edge for the trial. The signer runs in the same Python process as your agent, with no extra service to start. You can switch to Standard or Regulated later by re-running the wizard with --tier standard or --tier regulated; only the deployment artifacts change, the application code stays the same.',
    command: '# answered inline; the wizard will prompt',
    artifact: '~/.vouch/onboarding.json (tier field)',
    previewLanguage: 'json',
    preview: `{
  "version": 1,
  "domain": "agent.acme.example",
  "did": "did:web:agent.acme.example",
  "tier": "standard",
  "steps": {
    "identity": { "status": "done" },
    "tier":     { "status": "done" }
  }
}`,
    eta: '1 minute',
  },
  {
    id: 'allowlist',
    num: 3,
    short: 'Allow-list',
    title: 'Define the action vocabulary',
    blurb:
      'Every action your agent is permitted to take needs a name, a description, and a resource scope. The wizard ships three starter vocabularies (read-only, read-write-scoped, regulated) and lets you paste your own. The verifier in step 5 will reject any credential whose action is not in this list.\n\nTRY IT LOCALLY FIRST: this step is already purely local. The allow-list is a static JSON file in your repo, not a hosted service. Use the read-only or read-write-scoped preset to start; you can edit vouch-allowlist.json and re-run the verifier with no redeploy.',
    command: '# pick a preset interactively',
    artifact: 'vouch-allowlist.json',
    previewLanguage: 'json',
    preview: `{
  "version": 1,
  "issuer": "did:web:agent.acme.example",
  "tier": "standard",
  "actions": [
    {
      "name": "search.web",
      "description": "Read-only web search",
      "scope": "https://*"
    },
    {
      "name": "read.file",
      "description": "Read a local file",
      "scope": "fs:read:./**"
    },
    {
      "name": "write.file",
      "description": "Write to an allow-listed directory",
      "scope": "fs:write:./out/**",
      "requires": { "max_delegation_depth": 1 }
    },
    {
      "name": "http.post",
      "description": "POST to a known partner API",
      "scope": "https://api.partner.example/**",
      "requires": { "max_delegation_depth": 0 }
    }
  ]
}`,
    eta: '5 minutes',
  },
  {
    id: 'toolwire',
    num: 4,
    short: 'Wire tools',
    title: 'Wire the agent tool-call layer to /sign',
    blurb:
      'The wizard generates a thin wrapper for your agent runtime. Every time the agent invokes a tool, the wrapper first calls the Sidecar /sign endpoint to mint a credential bound to that action; the verifier in step 5 will require the credential. The example below is Python; pass --lang typescript or --lang go for the other reference SDKs.\n\nTRY IT LOCALLY FIRST: the wrapper points at SIDECAR_URL = "http://127.0.0.1:8877/sign" by default, the address the sidecar listens on, so a sidecar started on your laptop just works. On the Edge tier you can also skip the HTTP hop and sign in-process with the SDK.',
    command: 'vouch onboard --resume --lang python',
    artifact: 'vouch-toolwire.py',
    previewLanguage: 'python',
    preview: `import json
from typing import Any, Callable, Dict, Optional

import httpx

SIDECAR_URL = "http://127.0.0.1:8877/sign"
ISSUER_DID = "did:web:agent.acme.example"


def vouch_headers(
    action: str, target: str, resource: str, valid_seconds: Optional[int] = None
) -> Dict[str, str]:
    """Ask the sidecar to sign one action and return the header to send with it.

    \`valid_seconds\` is how long the signature stays valid. Leave it out to get
    the sidecar's default.
    """
    request: Dict[str, Any] = {
        "intent": {"action": action, "target": target, "resource": resource}
    }
    if valid_seconds is not None:
        request["validSeconds"] = valid_seconds
    response = httpx.post(SIDECAR_URL, json=request, timeout=2.0)
    response.raise_for_status()
    credential = response.json()
    if credential.get("issuer") != ISSUER_DID:
        raise RuntimeError("the sidecar signed as an unexpected issuer")
    return {"Vouch-Token": json.dumps(credential, separators=(",", ":"))}


def vouch_tool(
    action: str, target: str, resource: str, valid_seconds: Optional[int] = None
) -> Callable:
    """Decorator: sign the action, then call the tool with \`_vouch_headers\` set."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            kwargs["_vouch_headers"] = vouch_headers(action, target, resource, valid_seconds)
            return fn(*args, **kwargs)

        return wrapped

    return decorator


# Example. This signature is good for two minutes:
# @vouch_tool(
#     "http.post",
#     target="partner-api",
#     resource="https://api.partner.example/orders",
#     valid_seconds=120,
# )
# def send_to_partner(body: dict, _vouch_headers=None):
#     return httpx.post("https://api.partner.example/orders", json=body, headers=_vouch_headers)`,
    eta: '10 minutes',
  },
  {
    id: 'verifier',
    num: 5,
    short: 'Verifier',
    title: 'Deploy a verifier at the API boundary',
    blurb:
      'The verifier middleware sits at every endpoint that an agent can call. It checks the Vouch-Token header, validates the signature against the issuer DID, and rejects requests whose action is not in your allow-list. The wizard emits FastAPI, Express, and Gin variants; the FastAPI version is shown below.\n\nTRY IT LOCALLY FIRST: the generated verifier carries your issuer public key from step 1, so the entire sign-and-verify loop runs end-to-end on localhost with no public DNS or .well-known path.',
    command: 'vouch onboard --resume --lang python',
    artifact: 'vouch-verifier.py',
    previewLanguage: 'python',
    preview: `import json
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException

from vouch.integrations.fastapi import VouchGate

ISSUER_DID = "did:web:agent.acme.example"
# The issuer's public key. Only credentials signed with its private half pass.
ISSUER_PUBLIC_KEY = '{"kty":"OKP","crv":"Ed25519","x":"<base64url public key>"}'
ALLOWLIST = json.loads(Path("vouch-allowlist.json").read_text())
ALLOWED_ACTIONS = {a["name"] for a in ALLOWLIST["actions"]}

gate = VouchGate(header="Vouch-Token", trusted_keys={ISSUER_DID: ISSUER_PUBLIC_KEY})


async def require_vouch(passport=Depends(gate)):
    """Reject a verified credential whose action is not on the allow-list."""
    if passport.action not in ALLOWED_ACTIONS:
        raise HTTPException(403, f"Action {passport.action!r} is not on the allow-list")
    return passport


app = FastAPI()


@app.post("/example")
async def example(passport=Depends(require_vouch)):
    return {"agent": passport.iss, "action": passport.action}`,
    eta: '10 minutes',
  },
  {
    id: 'heartbeat',
    num: 6,
    short: 'Heartbeat',
    title: 'Deploy a heartbeat validator',
    blurb:
      'Long-running agents need a continuous trust signal. At every interval the agent sends a signed heartbeat to its validator, and the validator answers with a short-lived, signed SessionVoucher. When the heartbeats stop, the vouchers run out and trust decays away. A single validator is enough for most workloads. The Regulated tier runs three, each with its own key, which the wizard sets automatically. Each of the three returns its own voucher, so a verifier can require vouchers from at least two of them. Short-lived agents can skip this step.\n\nTRY IT LOCALLY FIRST: docker run -p 127.0.0.1:8088:8088 -v vouch-heartbeat:/data ghcr.io/vouch-protocol/heartbeat:0.1.0 --host 0.0.0.0 --create-identity --accept-any-did-key starts one validator on your laptop that takes heartbeats from any did:key agent. Give your dev agent a did:key identity for the trial: with --accept-any-did-key the validator takes did:key agents, which need no DID document. Point the agent at http://localhost:8088/heartbeat. For production, name your agent with --agent instead, as the Kubernetes YAML below does, and apply it with kubectl apply -f.',
    command: 'vouch onboard --resume',
    artifact: 'vouch-heartbeat.yaml',
    previewLanguage: 'yaml',
    preview: `# Vouch Protocol heartbeat validators for agent did:web:agent.acme.example.
#
# Runs 1 validator(s). Each has its own signing key, made on its first
# start and kept on its own volume, and its own address:
#   vouch-heartbeat-0.vouch-heartbeat:8088 (and -1, -2, ... for more)
# At every interval the agent sends a signed heartbeat to each validator
# (POST /heartbeat). A validator that accepts it answers with a short-lived,
# signed SessionVoucher. When the heartbeats stop, the vouchers run out and
# the agent's trust decays away.
apiVersion: v1
kind: Service
metadata:
  name: vouch-heartbeat
spec:
  clusterIP: None
  selector: { app: vouch-heartbeat }
  ports:
    - port: 8088
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: vouch-heartbeat
spec:
  serviceName: vouch-heartbeat
  replicas: 1
  selector:
    matchLabels: { app: vouch-heartbeat }
  template:
    metadata:
      labels: { app: vouch-heartbeat }
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        fsGroup: 10001
        seccompProfile: { type: RuntimeDefault }
      containers:
        - name: validator
          image: ghcr.io/vouch-protocol/heartbeat:0.1.0
          args: ["--host", "0.0.0.0", "--create-identity", "--agent", "did:web:agent.acme.example"]
          ports:
            - containerPort: 8088
          readinessProbe:
            httpGet: { path: /healthz, port: 8088 }
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: { drop: [ALL] }
          resources:
            requests: { cpu: 50m, memory: 128Mi }
            limits: { cpu: 500m, memory: 512Mi }
          volumeMounts:
            - name: data
              mountPath: /data
  volumeClaimTemplates:
    - metadata:
        name: data
      spec:
        accessModes: ["ReadWriteOnce"]
        resources:
          requests:
            storage: 16Mi`,
    eta: '5 minutes',
  },
];
