/**
 * Six-step adoption path from the Vouch Protocol paper, section 12.2, plus
 * the steps that come after the wizard.
 *
 * This data drives the /onboard stepper page. Steps 1 to 6 mirror the steps
 * of the `vouch onboard` CLI wizard (see vouch/onboard.py and
 * docs/onboarding-wizard-spec.md). Steps marked `afterWizard` are the common
 * next moves once the wizard is done, each with its own command. The command shown is the literal CLI
 * invocation; the preview is a snapshot of the artifact the wizard would
 * write at that step for a representative input.
 */

export interface OnboardStep {
  /** URL anchor and stepper id. */
  id: string;
  /** Step number, from 1. */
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
  /** True for a step that comes after the wizard's six. */
  afterWizard?: boolean;
}

export const ONBOARD_STEPS: OnboardStep[] = [
  {
    id: 'identity',
    num: 1,
    short: 'Identity',
    title: 'Generate the issuer DID',
    blurb:
      'The wizard generates an Ed25519 keypair, derives a did:web identifier from your domain, and writes a standards-aligned DID Document. You publish the document at /.well-known/did.json on the domain you chose; everything downstream resolves the issuer through that path.\n\nTRY IT LOCALLY FIRST: pass --domain localhost. The wizard still emits a valid keypair and a did.json, but you do not publish it. The key is saved in ~/.vouch/keys, so the signer in later steps can sign as that identity, and you can try the wizard before owning a domain.\n\nPOST-QUANTUM: both proofs are on by default, and did.json lists the post-quantum key as #key-2. Use --no-post-quantum only when every verifier you serve checks Ed25519 alone. For an optional third proof, a hash-based SLH-DSA one (FIPS 205), add that key with vouch init --add-post-quantum-key --slh-dsa.',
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
    id: 'policy',
    num: 3,
    short: 'Policy',
    title: 'Write the policy: which actions your agent may sign',
    blurb:
      'Every action your agent may take is a rule in vouch-policy.json, the one policy file the sidecar and your guards read. The wizard ships three starter sets (read-only, read-write-scoped, regulated). The sidecar signs only what the rules allow for its DID, and the verifier in step 5 rejects any credential whose action the rules do not allow.\n\nTRY IT LOCALLY FIRST: this step is already purely local. The policy is a JSON file in your repo, not a hosted service. Start with the read-only or read-write-scoped set; edit vouch-policy.json (narrow each target and resource) and check it with vouch policy check.',
    command: '# pick a preset interactively',
    artifact: 'vouch-policy.json',
    previewLanguage: 'json',
    preview: `{
  "version": 1,
  "description": "Written by vouch onboard (read-write-scoped preset): the actions did:web:agent.acme.example may sign and your API accepts. Narrow target and resource for each action before production.",
  "trust": {
    "issuers": [
      "did:web:agent.acme.example"
    ]
  },
  "rules": [
    {
      "did": "did:web:agent.acme.example",
      "allow": [
        {
          "id": "search.web",
          "action": "search.web",
          "target": "*",
          "resource": "**"
        },
        {
          "id": "read.file",
          "action": "read.file",
          "target": "*",
          "resource": "**"
        },
        {
          "id": "write.file",
          "action": "write.file",
          "target": "*",
          "resource": "**"
        },
        {
          "id": "http.post",
          "action": "http.post",
          "target": "*",
          "resource": "**"
        }
      ]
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
    # Straight to the sidecar: trust_env=False uses no proxy from the environment.
    response = httpx.post(SIDECAR_URL, json=request, timeout=2.0, trust_env=False)
    response.raise_for_status()
    credential = response.json()
    if credential.get("issuer") != ISSUER_DID:
        raise RuntimeError("the sidecar signed as an unexpected issuer")
    return {"Vouch-Credential": json.dumps(credential, separators=(",", ":"))}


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
      'The verifier middleware sits at every endpoint that an agent can call. It checks the Vouch-Credential header, validates the signature against the issuer DID, and rejects requests whose action your policy does not allow. The wizard emits FastAPI, Express, and Gin variants; the FastAPI version is shown below.\n\nTRY IT LOCALLY FIRST: the generated verifier carries your issuer public key from step 1, so the entire sign-and-verify loop runs end-to-end on localhost with no public DNS or .well-known path.',
    command: 'vouch onboard --resume --lang python',
    artifact: 'vouch-verifier.py',
    previewLanguage: 'python',
    preview: `import json
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request

import vouch

ISSUER_DID = "did:web:agent.acme.example"
# The issuer's public key. Only credentials signed with its private half pass.
ISSUER_PUBLIC_KEY = '{"kty":"OKP","crv":"Ed25519","x":"<base64url public key>"}'
# The issuer's post-quantum (ML-DSA-44) public key, #key-2 in did.json.
# Credentials must carry both proofs, and this key checks the second one.
ISSUER_MLDSA_KEY = (
    "<base64url ML-DSA public key>"
)
POLICY = json.loads(Path("vouch-policy.json").read_text())
# This gate checks the action alone. A rule that says more than an action on
# any target and resource needs vouch.Guard, which checks all of it. So does an
# except in any block, as it can hold for this issuer through a grant.
ALLOWED_ACTIONS = set()
for block in POLICY["rules"]:
    # The policy's rules for this issuer (or every issuer, "*").
    mine = block["did"] in (ISSUER_DID, "*")
    for entry in block["allow"]:
        if set(entry) - {"id", "action", "target", "resource"} or (
            mine
            and (
                not isinstance(entry.get("action"), str)
                or entry["action"] in ("", "*")
                or (entry.get("target"), entry.get("resource")) != ("*", "**")
            )
        ):
            raise SystemExit(
                "This starter gate checks the action alone, and a rule in the policy says more: "
                'an action that is empty or "*", a target other than "*", a resource other than '
                '"**", or another key. '
                "Check calls with vouch.Guard, which reads all of the policy"
            )
        if mine:
            ALLOWED_ACTIONS.add(entry["action"])
MAX_TOKEN_BYTES = 256 * 1024


async def require_vouch(request: Request):
    """Verify the Vouch-Credential header, then check the policy allows its action."""
    tokens = request.headers.getlist("Vouch-Credential")
    if not any(tokens):
        raise HTTPException(401, "Missing Vouch-Credential")
    if len(tokens) > 1:
        raise HTTPException(401, "Send the Vouch-Credential header once")
    token = tokens[0]
    if len(token) > MAX_TOKEN_BYTES:
        raise HTTPException(413, "Vouch-Credential too large")
    ok, passport = vouch.verify(
        token,
        public_key=ISSUER_PUBLIC_KEY,
        mldsa_public_key=ISSUER_MLDSA_KEY,
        allow_did_resolution=False,
    )
    if not ok or passport is None or passport.issuer != ISSUER_DID:
        raise HTTPException(401, "Invalid Vouch-Credential")
    if passport.action not in ALLOWED_ACTIONS:
        raise HTTPException(403, f"The policy does not allow action {passport.action!r}")
    return passport


app = FastAPI()


@app.post("/example")
async def example(passport=Depends(require_vouch)):
    return {"agent": passport.issuer, "action": passport.action}`,
    eta: '10 minutes',
  },
  {
    id: 'heartbeat',
    num: 6,
    short: 'Heartbeat',
    title: 'Deploy a heartbeat vitals service',
    blurb:
      'Long-running agents need a continuous trust signal. At every interval the agent sends a signed heartbeat to its vitals service, and the vitals service answers with a short-lived, signed live pass (a LivePass). When the heartbeats stop, the live passes run out and trust decays away. This applies where the guard requires a live pass. A single vitals service is enough for most workloads. The Regulated tier runs three, each with its own key, which the wizard sets automatically. Each of the three returns its own live pass, so a verifier can require live passes from at least two of them. Short-lived agents can skip this step.\n\nTRY IT LOCALLY FIRST: save {"version": 1, "heartbeat": {"vitalsService": {"acceptAnyDidKey": true}}} as trial-policy.json, then run vouch vitals --create-identity --policy trial-policy.json. That starts one vitals service on your laptop that takes heartbeats from any did:key agent, which needs no DID document. Give your dev agent a did:key identity for the trial and point it at http://localhost:8088/heartbeat. For production, name your agent under heartbeat.vitalsService.agents in the policy file. The Kubernetes YAML below is applied with kubectl apply -f.',
    command: 'vouch onboard --resume',
    artifact: 'vouch-heartbeat.yaml',
    previewLanguage: 'yaml',
    preview: `# Vouch Protocol heartbeat vitals services for agent did:web:agent.acme.example.
#
# Runs 1 vitals service(s). Each has its own signing key, made on its first
# start and kept on its own volume, and its own address:
#   vouch-heartbeat-0.vouch-heartbeat:8088 (and -1, -2, ... for more)
# At every interval the agent sends a signed heartbeat to each vitals service
# (POST /heartbeat). A vitals service that accepts it answers with a short-lived,
# signed LivePass. When the heartbeats stop, the live passes run out and
# the agent's trust decays away.
#
# Each vitals service reads what it accepts from the heartbeat.vitalsService section of
# its policy file (the ConfigMap below): it takes heartbeats only from the
# agents named there. A heartbeat carries two signatures. The second key of a
# did:web agent comes from its DID document. For a did:key agent, add
# "--mldsa-key", "DID=KEY" to the args, with the key that
# \`vouch whoami --mldsa-key\` prints.
apiVersion: v1
kind: ConfigMap
metadata:
  name: vouch-heartbeat-policy
data:
  vouch-policy.json: |
    {"version":1,"heartbeat":{"vitalsService":{"agents":["did:web:agent.acme.example"]}}}
---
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
        fsGroupChangePolicy: OnRootMismatch
        seccompProfile: { type: RuntimeDefault }
      containers:
        - name: vitals service
          image: ghcr.io/vouch-protocol/heartbeat:5.1.0
          args: ["--host", "0.0.0.0", "--create-identity", "--policy", "/etc/vouch/vouch-policy.json"]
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
            - name: policy
              mountPath: /etc/vouch
              readOnly: true
      volumes:
        - name: policy
          configMap:
            name: vouch-heartbeat-policy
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
  {
    id: 'mcp',
    num: 7,
    short: 'MCP client',
    title: 'Connect an MCP client',
    blurb:
      'Claude Desktop, Cursor and any other MCP client can sign and verify through vouch-mcp-signer, the Vouch Protocol MCP server. It signs only what your policy file allows for its own DID. The key stays in the server\'s process, so the model only sees signed credentials. Add the server to your client\'s MCP config as shown below.\n\nRunning your own MCP server? Change one import and every tool on it checks a credential before it runs: vouch.guard.mcp in Python (pip install "vouch-protocol[mcp]"), or the @vouch-protocol-official/mcp-guard package in TypeScript.\n\nTRY IT LOCALLY FIRST: the config below starts the server over stdio, on your own machine, for the one client that launched it. Point --policy at the vouch-policy.json from step 3.',
    command: 'pip install vouch-mcp-signer',
    artifact: 'your MCP client config',
    previewLanguage: 'json',
    preview: `{
  "mcpServers": {
    "vouch": {
      "command": "vouch-mcp-signer",
      "args": ["--policy", "/path/to/vouch-policy.json"]
    }
  }
}`,
    eta: '5 minutes',
    afterWizard: true,
  },
  {
    id: 'framework',
    num: 8,
    short: 'Framework',
    title: 'Sign tool calls in your framework',
    blurb:
      'If your agent runs on a framework, one install extra signs each tool call before it runs. The extras include langchain, langgraph, crewai, openai, agent-framework, pydantic-ai, strands, llama-index, claude-agent-sdk, a2a and goose. Each is one install and one import with the same name, and sign_tools wraps your tools in every framework module. The LangChain version is shown below.\n\nTRY IT LOCALLY FIRST: signing uses the identity vouch init made. Pass on_signed to collect each credential as it is signed, so you can see exactly what your agent signed on a local run.',
    command: 'pip install "vouch-protocol[langchain]"',
    artifact: 'agent.py',
    previewLanguage: 'python',
    preview: `from langchain.agents import create_agent
from vouch.integrations.langchain import sign_tools

seen = []
tools = sign_tools([search, fetch_page], on_signed=seen.append)
agent = create_agent(model, tools=tools)`,
    eta: '5 minutes',
    afterWizard: true,
  },
  {
    id: 'grants',
    num: 9,
    short: 'Grants',
    title: 'Hand out a delegation grant',
    blurb:
      'A grant gives another agent part of what you may do: an action, a resource and, optionally, a target, for a set time. The agent can pass a narrower part on to a worker, and a grant broader than its parent is refused. The verifier names where a chain may start (the trusted roots) and checks every link.\n\nTRY IT LOCALLY FIRST: with did:key identities nothing needs to be hosted. The same flow runs in one Python file with three in-memory identities, as shown below.',
    command:
      'vouch delegate --to <agent DID> --action submit_claim --target claim:HC-001 --resource orders --valid-for 8h --out grant.json',
    artifact: 'delegate.py',
    previewLanguage: 'python',
    preview: `import vouch
# AgentIdentity is new in 5.0.0; on 4.4.1 use Agent.
from vouch import AgentIdentity

company, agent, worker = AgentIdentity(persist=False), AgentIdentity(persist=False), AgentIdentity(persist=False)

grant = company.delegate(
    action="submit_claim", target="claim:HC-001", resource="orders", to=agent.did,
)
sub_grant = agent.delegate(
    action="submit_claim", target="claim:HC-001", resource="orders/HC-001",
    to=worker.did, parent_credential=grant,
)
chain = vouch.grant_chain(grant, sub_grant)   # a list of grants, root first

action = worker.sign(
    action="submit_claim", target="claim:HC-001", resource="orders/HC-001",
    parent_credential=chain,
)
# A did:key names only the Ed25519 key, so give the verifier each ML-DSA key.
mldsa = {a.did: a.signer.public_key_mldsa() for a in (company, agent, worker)}
ok, passport = vouch.verify(action, trusted_root=[company.did], mldsa_key_resolver=mldsa.get)
print(ok, passport.issuer == worker.did)   # True True`,
    eta: '10 minutes',
    afterWizard: true,
  },
  {
    id: 'fence',
    num: 10,
    short: 'Fence',
    title: 'Run the agent under its grant',
    blurb:
      'vouch run starts the agent inside a fence the Linux kernel enforces: it reaches its workspace and the paths you add, and never the folder that holds your keys. Add --grant and a small helper, vouch-ebpf, also holds the agent to what a signed grant lists in its kernelScope. Every file open, create, remove and rename, every outgoing connection and every packet it sends is checked, and anything not listed is refused. --grant-issuer names who must have issued the root grant, and --audit writes each decision as one line of JSON.\n\nTRY IT LOCALLY FIRST: start with the plain fence, vouch run -- python agent.py, and add --plan to see the fence without running anything. It needs Linux 5.13 or newer with Landlock, and no administrator rights.',
    command:
      'vouch run --grant ~/grants/agent.json --grant-issuer did:key:z6Mk... --audit ~/agent-logs/run-1.jsonl -- python agent.py',
    artifact: 'kernelScope in the grant',
    previewLanguage: 'json',
    preview: `"kernelScope": [
  {"kind": "file", "path": "/srv/project", "ops": ["read", "write"]},
  {"kind": "connect", "host": "api.example.com", "port": 443},
  {"kind": "icmp", "host": "192.0.2.10"}
]`,
    eta: '10 minutes',
    afterWizard: true,
  },
];
