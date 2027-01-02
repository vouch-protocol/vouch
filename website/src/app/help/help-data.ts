/**
 * Vouch Protocol Help Guides
 *
 * Long-form guides grouped into a few sections. Each guide covers one job,
 * with short sub-sections a reader can skim. A sub-section heading can
 * carry its own anchor, `## Heading {#anchor}`, so links to a topic land
 * on the right spot even when several topics share one guide.
 *
 * Every guide is grounded in shipped code, no aspirational steps.
 */

export interface HelpArticle {
  /** URL anchor */
  id: string;
  /** Short title shown in sidebar nav and article header */
  title: string;
  /** One-line summary for the section index */
  summary: string;
  /** Markdown-ish content body (see renderer for supported syntax) */
  body: string;
  /** Older anchors that should land on this article */
  aliases?: string[];
}

export interface HelpSection {
  id: string;
  title: string;
  description: string;
  /** Top-level agent domain for the page toggle. Defaults to 'agents' (software agents). */
  domain?: 'agents' | 'robotics';
  /** Older anchors that should land on this section */
  aliases?: string[];
  articles: HelpArticle[];
}

export const HELP_SECTIONS: HelpSection[] = [
  {
    id: 'getting-started',
    title: 'Getting started',
    description:
      'Install Vouch Protocol in your language and sign your first credential on your own laptop. You need no domain and no hosting. Each quickstart ends with the small change that takes it live.',
    articles: [
      {
        id: 'quickstart-5-minutes',
        title: '5-minute quickstart',
        summary:
          'From nothing to a working result in 5 minutes, in Python or TypeScript: sign with two signatures, check it, give a helper a job card from one prompt, and see a call outside the card refused.',
        body: `
In 5 minutes you go from nothing to a working result. You make an identity, sign a credential, and check it. Then you give a helper a job card from one prompt, and watch a guard refuse a call the card does not allow.

Everything runs on your own computer. You need no domain and no server. It needs Vouch Protocol 5.0.0 or newer (the TypeScript SDK 6.0.0 or newer).

## Step 1: install

\`\`\`bash
pip install vouch-protocol                # Python, and the vouch command
npm i @vouch-protocol-official/sdk        # TypeScript
\`\`\`

The \`vouch\` command comes with the Python package. For TypeScript, install both: pip gives you \`vouch init\`, npm gives you the SDK.

## Step 2: make your identity

\`\`\`bash
vouch init
\`\`\`

It prints your new DID, the name others know you by. Yours is different:

\`\`\`text
🔑 NEW AGENT IDENTITY GENERATED

DID: did:key:z6MknVDoE9wyyV6CmQg9RKSHP8fCzRgEVNyGeLp8EkJ1iShQ
\`\`\`

Your identity holds two keys. One is Ed25519, the signature in wide use today. The other is ML-DSA, which is built to hold up against quantum computers. Your computer's own vault keeps the lock (the macOS Keychain, Windows, or the keyring or TPM on Linux), so there is nothing to type.

No vault on this computer, such as a server or a container? Then \`vouch init\` asks you for a passphrase to lock the key with, even with \`--yes\`. In a script, with no terminal, it stops and prints the command to run. To try things out with no lock, run \`vouch init --no-passphrase\`. It saves the identity in a file only you can read.

## Step 3: sign a credential

A credential is a signed note that says what your agent did. It now carries both signatures by default.

\`\`\`python
from vouch import AgentIdentity

me = AgentIdentity.load()  # the identity \`vouch init\` saved
credential = me.sign(action="read", target="crm", resource="customers/7")
print("Signatures:", ", ".join(proof["cryptosuite"] for proof in credential["proof"]))
\`\`\`

\`\`\`text
Signatures: eddsa-jcs-2022, mldsa44-jcs-2024
\`\`\`

## Step 4: check it

\`\`\`python
ok, passport = me.verify(credential)
print("Valid:", ok, "| signed by me:", passport.issuer == me.did)
\`\`\`

\`\`\`text
Valid: True | signed by me: True
\`\`\`

## Step 5: give a helper a job card from one prompt

A job card is a permission for one job. You write one prompt, and Vouch Protocol drafts the card. You read it and say yes once. It uses plain word rules, no AI model.

\`\`\`python
from vouch.job import MemoryJobStore

helper = AgentIdentity(persist=False)  # a helper agent, kept in memory
tools = [
    {"name": "look_up_customer", "arguments": ["customer_id"]},
    {"name": "delete_customer", "arguments": ["customer_id"]},
]
store = MemoryJobStore()  # the card's count, kept in memory


def say_yes(screen, body):
    print(screen)
    return True  # in your app, ask the person here


card = me.job_card(
    "Look up 3 customers",
    to=helper,
    tools=tools,
    target="crm",
    store=store,
    approve=say_yes,
)
\`\`\`

You see the card. The prompt asked for 3 lookups, so the helper gets 3. It never asked for a delete, so a delete waits for your yes:

\`\`\`text
JOB CARD    ends in 1 hour
"Look up 3 customers"

For:        this agent (did:key:z6Mk...uSW)
Shared by:  this agent and every helper it creates

LIMITED
  look up customer     look_up_customer 3 different customers

ASK ME FIRST
  delete customer      delete_customer

Everything else is refused.
Counted at: this computer
Fence: off. Your agent's own code could reach anything you can.
That includes the counts on this computer: the limits hold for an agent that plays fair, and only the fence makes them hold for one that does not.
Your key is not locked. An agent that reads it can sign as you.
\`\`\`

"This agent" is the helper, and its DID ends differently in yours. The last line shows because this run used \`vouch init --no-passphrase\`.

You also see a note on stderr: \`AgentIdentity minted identity did:key:... (did:key, in memory only, not persisted)\`. It is about the helper. A helper is made for one run and never saved, so this note is expected.

## Step 6: watch a call outside the card get refused

A guard stands in front of your tools and checks every call. It trusts cards you sign, so it pins both of your keys.

\`\`\`python
from vouch import Guard
from vouch.policy import Rules

rules = Rules(target="crm", roots=[me.did]).trust_key(me)
for tool in tools:
    rules = rules.allow(tool["name"], resource="job:*/*")
guard = Guard(rules, job_store=store, audit=False)


def ask(action, **arguments):
    request = helper.sign_call(action, parent_credential=card, **arguments)
    decision = guard.check_call(request)
    return "ALLOWED" if decision.allowed else "REFUSED: " + (decision.help or decision.reason)


for number in range(1, 5):
    print(f"Look up customer {number}:", ask("look_up_customer", customer_id=f"C{number}"))
print("Delete customer 1:", ask("delete_customer", customer_id="C1"))
\`\`\`

\`\`\`text
Look up customer 1: ALLOWED
Look up customer 2: ALLOWED
Look up customer 3: ALLOWED
Look up customer 4: REFUSED: This kind of action has used up its number on the job card, for the agent and all its helpers. The rest of the work can go on, and the owner can allow one more with vouch job approve.
Delete customer 1: REFUSED: The job card says this action needs the owner's yes first. Wait for the owner to approve the request, then sign the call again.
\`\`\`

Three lookups go through. The 4th is over the card's limit, and the delete needs your yes, so the guard refuses both. The guard also writes one line per call to its log (stderr), such as \`DENY ... job limit reached\`.

All of it is in one file: [examples/quickstart_5min.py](https://github.com/vouch-protocol/vouch/blob/main/examples/quickstart_5min.py). Run \`vouch init\` once, then \`python examples/quickstart_5min.py\`.

## The same in TypeScript

Run \`vouch init\` first, as in step 2. Then save this as \`quickstart.mjs\` and run \`node quickstart.mjs\`:

\`\`\`js
import { AgentIdentity, Guard, MemoryJobStore, policyFromObject } from '@vouch-protocol-official/sdk';

// Steps 3 and 4: sign with two signatures, then check
const me = await AgentIdentity.load(); // the identity \`vouch init\` saved
const credential = await me.sign({ action: 'read', target: 'crm', resource: 'customers/7' });
console.log('Signatures:', credential.proof.map((proof) => proof.cryptosuite).join(', '));
const result = await me.verify(credential);
console.log('Valid:', result.valid, '| signed by me:', result.passport?.issuer === me.did);

// Step 5: one prompt becomes a job card for a helper
const helper = await AgentIdentity.create(undefined, { persist: false });
const tools = [
  { name: 'look_up_customer', arguments: ['customer_id'] },
  { name: 'delete_customer', arguments: ['customer_id'] },
];
const store = new MemoryJobStore();
const card = await me.jobCard('Look up 3 customers', {
  to: helper,
  tools,
  target: 'crm',
  store,
  approve: (screen) => {
    console.log(screen);
    return true; // in your app, ask the person here
  },
});

// Step 6: a guard that trusts cards you sign, with both of your keys pinned
const myKeys = { ed25519: await me.signer.getPublicKeyMultikey(), mldsa: me.signer.publicKeyMLDSAMultikey() };
const policy = policyFromObject({
  version: 1,
  target: 'crm',
  trust: { roots: [me.did], keys: { [me.did]: myKeys } },
  rules: [{ did: '*', allow: tools.map((tool) => ({ action: tool.name, resource: 'job:*/*' })) }],
});
const guard = new Guard(policy, { jobStore: store, audit: false });

async function ask(action, args) {
  const request = await helper.signCall(action, args, { parentCredential: card });
  const decision = await guard.checkCall(request);
  return decision.allowed ? 'ALLOWED' : \`REFUSED: \${decision.help ?? decision.reason}\`;
}
for (let n = 1; n <= 4; n++) {
  console.log(\`Look up customer \${n}:\`, await ask('look_up_customer', { customer_id: \`C\${n}\` }));
}
console.log('Delete customer 1:', await ask('delete_customer', { customer_id: 'C1' }));
\`\`\`

It prints the same lines as the Python steps, with \`Valid: true | signed by me: true\` in lower case.

If \`vouch init\` kept the lock in your computer's vault, TypeScript opens it through the \`vouch-sidecar\` program. When that program is missing, \`AgentIdentity.load()\` says so, and the first \`npx vouch-sidecar-ts\` run downloads it.

## What you just did

- Made one identity with two keys.
- Signed a credential with both signatures, and checked it.
- Turned one prompt into a job card, and said yes once.
- Saw the guard let 3 lookups through, and refuse the 4th and the delete.

Next: write the card's limits yourself (\`vouch job --limits card.yaml\`), or put a guard in front of a real MCP server with [the first lesson](https://github.com/vouch-protocol/vouch/blob/main/docs/lessons/first-protected-mcp-server.md).
`,
      },
      {
        id: 'quickstart-python',
        title: 'Python quickstart',
        summary:
          'Install with pip, then sign and check a credential on your own machine in about five minutes.',
        body: `
This guide gets you from nothing to a signed and checked credential in Python. Use it when you want to try Vouch Protocol on your laptop before you put anything online.

With Vouch Protocol 5.0.0 or newer, there is also a notebook lesson you can run: start a guarded MCP server (one with customer tools), sign a call, see a wrong call refused, then share a smaller permission with a second agent. [Open the notebook lesson](https://github.com/vouch-protocol/vouch/blob/main/examples/notebooks/01-first-guarded-server.ipynb).

## Install

\`\`\`bash
# Linux and macOS: one line (on Windows, use pip below)
curl -fsSL https://vouch-protocol.org/install.sh | sh

# Or with pip on any platform
pip install vouch-protocol
\`\`\`

Post-quantum signing comes in the box and is on by default. Every credential that \`sign\` and \`delegate\` make carries two proofs, an \`eddsa-jcs-2022\` proof and an ML-DSA proof (\`mldsa44-jcs-2024\`, or \`mldsa65-jcs-2024\` when the identity was made with ML-DSA-65), and there is nothing extra to install for it.

The package has the Vouch Protocol Rust core built in. So the signer, the verifier and the delegation checks give the same answers as every other SDK.

pip picks a ready-made wheel for your platform (one wheel covers Python 3.9 and later), so you need no compiler. On a platform with no ready-made wheel, pip builds from source, and that needs a Rust toolchain (https://rustup.rs). An editable install from a checkout, \`pip install -e ".[dev]"\`, needs one too.

Not ready to write code yet? Two shortcuts:

- Run \`vouch\` with no arguments for a short menu: sign your git commits, or create an agent identity.
- Run \`vouch onboard --quick\` to set up an agent with recommended defaults in one command. It signs with both proofs: the \`did.json\` it writes lists the post-quantum key (\`#key-2\`). Add \`--no-post-quantum\` only for an Ed25519-only setup.

## Step 1 - Sign and verify locally

Start on your own machine. No domain, no hosting, no internet. Everything runs inside your Python process. An \`AgentIdentity\` holds an identity and signs with it, so one object does both:

\`\`\`python
from vouch import AgentIdentity

# A new identity (a did:key), kept in memory only. Nothing is published anywhere.
agent = AgentIdentity(persist=False)

# sign takes the intent directly (action, target, resource required).
signed = agent.sign(
    action="submit_claim",
    target="claim:HC-001",
    resource="https://insurance.example.com/claims/HC-001",
)

# The agent knows its own key, so it can check its own credential right here.
# In production the verifier finds the key from the issuer's DID instead.
ok, passport = agent.verify(signed)
assert ok
print("verified intent:", passport.intent)
\`\`\`

\`persist=False\` keeps the key in memory, and the agent prints a note saying so. That is what you want for a first try.

That's the whole round trip: an identity, a signed W3C Verifiable Credential with a Data Integrity proof (\`eddsa-jcs-2022\`), and a check of it. All in your own process, with no web server, no public DNS and no .well-known path.

A verifier never says "valid" without checking the proof. If it has no key and can't find one, the answer is \`False\`. The result also says why: run \`outcome = vouch.verify(signed)\`, then read \`outcome.reason\` (here, that the issuer is a did:key nobody pinned or listed).

A verifier accepts a credential that is valid for 12 hours or less only once, so nobody can copy it and send it again. Checking the same credential a second time returns \`(False, None)\` with the reason "this credential was already used". To check one credential twice in a demo, pass \`replay_store=False\`.

Protecting an MCP server? [The first lesson](https://github.com/vouch-protocol/vouch/blob/main/docs/lessons/first-protected-mcp-server.md) builds one in about ten minutes, from install to a helper agent with a smaller permission.

\`sign\` already adds both proofs, an Ed25519 one and an ML-DSA-44 one. Your own agent checks them with \`agent.verify(signed)\`, because it knows its own keys. Someone else needs both of your public keys:

\`\`\`python
from vouch.verifier import Verifier

signed = agent.signer.sign(
    action="submit_claim",
    target="claim:HC-001",
    resource="https://insurance.example.com/claims/HC-001",
)
ok, passport = Verifier.verify(
    signed,
    public_key=agent.public_key_jwk,
    mldsa_public_key=agent.signer.public_key_mldsa(),
)
\`\`\`

In production, a did:web DID lists the ML-DSA-44 key in its DID Document, and the verifier finds it there. \`vouch did-document\` writes it by default.

For Ed25519 alone, pass \`post_quantum=False\` to \`sign\`, and the verifier passes \`require_post_quantum=False\`.

## Step 2 - When you are ready to publish

The local trial used a key pair that lived only in memory. For production, make a saved identity on a domain you control, and sign with that. Use the CLI for this, because the key you sign with must be the key your DID Document lists:

\`\`\`bash
vouch init --domain agent.example.com
vouch did-document --out did.json
\`\`\`

1. The first command saves the identity in your keystore (\`~/.vouch/keys\`). It also fixes the address its DID Document must be served from.
2. The second writes that DID Document. Publish it at \`https://agent.example.com/.well-known/did.json\`, so any verifier on the internet can look it up.

Then sign with the saved identity. \`resolve_signer()\` finds it in your keystore:

\`\`\`python
from vouch.autosign import resolve_signer

signer = resolve_signer()  # the identity \`vouch init\` saved

signed = signer.sign(
    intent={
        "action": "submit_claim",
        "target": "claim:HC-001",
        "resource": "https://insurance.example.com/claims/HC-001",
    },
    valid_seconds=300,
)
\`\`\`

Now a verifier doesn't need you to hand it the key. It finds the key in your published DID Document:

\`\`\`python
from vouch.verifier import Verifier

# Production: the verifier finds the key in https://agent.example.com/.well-known/did.json.
ok, passport = Verifier.verify(signed)
\`\`\`

If you've saved more than one identity, set \`VOUCH_DID\` to the one to sign with.

Without \`--domain\`, \`vouch init\` makes a \`did:key\` instead. You host nothing. Anyone who has your two public keys can check what it signs, even offline. The DID holds one key, and \`vouch whoami --mldsa-key\` prints the second.

## What you have now

- A credential you signed and checked, all inside Python
- A standard Verifiable Credential with a Data Integrity proof, ready to send to others
- A two-command path to production when you want the agent on the public internet

Next: read about [the post-quantum proof](#hybrid-pq) or [adding a delegation chain](#delegation-chains).

## Installing only what you use {#install-extras}

\`pip install vouch-protocol\` gives you signing, verifying, delegation, revocation, the guard engine and the heartbeat runtime. Everything else is an optional extra, so you install only what you use:

\`\`\`bash
pip install "vouch-protocol[fastapi]"
pip install "vouch-protocol[langchain,mcp]"
\`\`\`

Each profile, server, guard adapter and framework integration has an extra of the same name:

| Group | Extras |
|---|---|
| Profiles | \`robotics\`, \`pacing\`, \`budgets\`, \`reasoning\`, \`reputation\`, \`media\`, \`transport\` |
| Guard adapters | \`mcp\`, \`fastapi\`, \`hasura\` |
| Servers | \`mcp-signer\`, \`vitals\`, \`media-server\` |
| Policy and operations | \`yaml\` (policy files written in YAML), \`redis\` (a replay store shared between replicas), \`metrics\`, \`tracing\` (OpenTelemetry spans), \`spiffe\` (the SPIFFE bridge) |
| Frameworks | \`langchain\`, \`langgraph\`, \`crewai\`, \`autogen\`, \`openai\`, \`agent-framework\`, \`pydantic-ai\`, \`strands\`, \`llama-index\`, \`claude-agent-sdk\`, \`a2a\`, \`goose\`, \`mlflow\`, \`safetensors\`, \`n8n\`, \`adk\`, \`vertex\`, \`streamlit\` |
| Cloud keys | \`aws\`, \`gcp\` |
| Everything | \`all\` |

Where each one lives in code:

- profiles under \`vouch.profiles\`
- servers under \`vouch.servers\`
- guard adapters under \`vouch.guard\`
- frameworks under \`vouch.integrations\`


\`import vouch\` loads none of them, so it stays small and fast. You can import the names most programs need straight from \`vouch\`: \`AgentIdentity\`, \`Signer\`, \`Verifier\`, \`sign\`, \`verify\`, \`sign_tools\`, \`delegate\`, \`grant_chain\`, \`Guard\`, \`Call\`, \`Decision\`, \`Policy\`, \`load_policy\`, \`StatusList\`, \`RevocationRegistry\`, \`HeartbeatSession\`, \`AuditTrail\` and a few more. Import anything else from its module, for example \`from vouch.crypto import jcs\`.

\`AgentIdentity\` holds an identity and signs with it. In TypeScript, import \`AgentIdentity\` from \`@vouch-protocol-official/sdk\`.

To call a tool on a guarded MCP server (such as one for your files or GitHub), use \`agent.call\` in Python and TypeScript, \`Call\` in Go, \`call\` in Rust, C++, Java and Swift, and \`CallAsync\` in .NET. To sign your own functions, use \`sign_tools\` (\`signTools\` or \`SignTools\`). For https, Rust (and Swift on Linux) needs a TLS function from you.

The framework packages you used to install on their own are now extras of the same names. The MCP signer is \`pip install vouch-mcp-signer\`, which is the same as \`pip install "vouch-protocol[mcp-signer]"\`.

Some extras need a newer Python than the core package:

- \`tracing\`, \`spiffe\`, \`strands\` and \`claude-agent-sdk\` need 3.10 or later.
- \`agent-framework\`, \`pydantic-ai\` and \`llama-index\` need 3.11 or later.

On an older Python, the extra installs nothing.

## Raspberry Pi {#raspberry-pi}

Vouch Protocol runs on a Raspberry Pi. There are ready-made wheels for both kinds of Raspberry Pi OS, so you need no compiler:

- **64-bit Raspberry Pi OS** (Pi 3, 4, 5 or Zero 2 W): pip picks the Linux aarch64 wheel.
- **32-bit Raspberry Pi OS** (Pi 2, 3, 4, 5 or Zero 2 W): pip picks the Linux armv7 wheel. Raspberry Pi OS already points pip at piwheels, which has 32-bit builds of the packages Vouch Protocol depends on.

Raspberry Pi OS wants Python packages in a virtual environment. Upgrade pip inside it first, so it knows the newest wheel names:

\`\`\`bash
python3 -m venv ~/vouch-env
~/vouch-env/bin/pip install --upgrade pip
~/vouch-env/bin/pip install vouch-protocol
\`\`\`

The original Pi Zero, Pi Zero W and Pi 1 use an older ARMv6 chip, and there's no ready-made wheel for them.

The Raspberry Pi Pico is a microcontroller, a tiny chip with no operating system. It can't run Python packages, but it can run the Rust core directly: see Microcontrollers.
`,
      },
      {
        id: 'quickstart-typescript',
        title: 'TypeScript quickstart',
        summary:
          'Sign and check a credential in Node, with no domain and no hosting.',
        body: `
This guide gets you signing and checking credentials in TypeScript. Use it when your agent or service runs in Node, the browser or an edge runtime. What you sign here checks out in Python too, and the other way round.

## Install

\`\`\`bash
npm install @vouch-protocol-official/sdk
\`\`\`

## Step 1 - Sign and verify locally

Start in Node. No web server, no domain, no internet. Save this as \`try-vouch.ts\` and run it with \`tsx try-vouch.ts\` (or compile it and run it with \`node\`):

\`\`\`ts
import {
  Signer,
  Verifier,
  generateIdentity,
} from '@vouch-protocol-official/sdk';

async function main() {
  // Generate an in-memory identity. The "domain" string is just a label
  // inside the DID; nothing is published anywhere yet.
  const identity = await generateIdentity('localhost');

  const signer = new Signer({
    privateKey: identity.privateKeyJwk,
    did: identity.did!,
  });

  // sign takes the intent directly (action, target, resource).
  const signed = await signer.sign({
    intent: {
      action: 'submit_claim',
      target: 'claim:HC-001',
      resource: 'https://insurance.example.com/claims/HC-001',
    },
    validSeconds: 300,
  });
  console.log('signed proof:', signed.proof);

  // Pass the public key for this local check. In production the verifier
  // finds the key in the issuer's DID document instead.
  const result = await Verifier.verify(signed, identity.publicKeyJwk);
  console.log('valid:', result.valid, 'reason:', result.reason);
}

main().catch(console.error);
\`\`\`

That's the whole round trip: a key pair, a signed credential with a Data Integrity proof (\`eddsa-jcs-2022\`), and a check of it, all in one Node process.

## Step 2 - When you are ready to publish

The local trial used \`did:web:localhost\` and a key pair that lived only in memory. To take an agent to production:

1. Pass your real domain to \`generateIdentity\` (or generate once with the Python CLI and import the JWK).
2. Publish the DID Document at \`https://your-domain/.well-known/did.json\`.

Then stop passing the key:

\`\`\`ts
const result = await Verifier.verify(signed);   // finds the did:web key over HTTPS
\`\`\`

## Cross-language interop

A credential signed in Python checks out in TypeScript, and the other way round. Both turn the credential into exactly the same bytes before signing, using a standard called JCS (RFC 8785).

The SDK also runs its rules on the Vouch Protocol Rust core, the same code every other SDK calls. That covers verifying, signing, delegation and grant chains, authority state and live passes. So it gives the same answer, and the same reason for a refusal, as Python.

The core comes as \`@vouch-protocol-official/core-wasm\`, and npm installs it with the SDK. The test vectors at [test-vectors/](https://github.com/vouch-protocol/vouch/tree/main/test-vectors) check that every language agrees.

## Browser vs Node

The TypeScript SDK works in both.

- **In Node,** the example above runs as it is. The core loads itself the first time you use the SDK.
- **In a browser or an edge runtime,** load the core once, before anything else. Serve \`vouch_core_wasm_bg.wasm\` from \`@vouch-protocol-official/core-wasm\` with your app, and pass its bytes to \`initCore\`:

\`\`\`ts
import { initCore } from '@vouch-protocol-official/sdk';

const bytes = await (await fetch('/vouch_core_wasm_bg.wasm')).arrayBuffer();
initCore(bytes);
\`\`\`

In the browser, keys are stored in IndexedDB, the browser's own database, in place of a platform key store. You can lock them behind WebAuthn (a passkey or fingerprint) if you like. The sign and verify calls are otherwise the same.

## Trusted roots and live passes

Trusted roots are the identities you trust directly. When you pass \`trustedRoot\`, a credential from anyone else needs a delegation chain that leads back to one of them. Without a chain, it's refused with \`delegation_chain_required\`. A host that applies its own chain rule can pass \`chainRequiredOutsideRoots: false\`.

A LivePass is a signed note from a heartbeat vitals service saying an agent's session is still live. To check one:

1. Call \`verifyLivePass(live_pass, vitals, { threshold })\`.
2. Call \`evaluateTrust(live_pass, threshold)\` to get its decayed trust, a score that fades over time.

The guard runs both for every tier that asks for a session.
`,
      },
      {
        id: 'quickstart-go',
        title: 'Go and sidecar quickstart',
        summary:
          'Run the signing sidecar on your laptop and sign from any language over local HTTP.',
        body: `
This guide gets the sidecar running on your own machine. The sidecar is a small program that holds the signing key and signs on request. Use it when your agent is written in a language with no Vouch Protocol SDK, or when you want the key kept outside the agent's process.

## Step 1 - Build and run on localhost

Build the binary from source:

\`\`\`bash
git clone https://github.com/vouch-protocol/vouch
cd vouch/go-sidecar
bash build-native.sh
go build ./cmd/vouch-sidecar
\`\`\`

Building needs Rust, Go and a C compiler, because the sidecar runs its rules on the Rust core. Run \`bash build-native.sh\` before \`go build\`: a \`go build\` before it stops with an error that says to run it.

Or skip the build:

- Download the binary for your platform from a \`sidecar-v*\` release at https://github.com/vouch-protocol/vouch/releases, and check it against the release's \`SHA256SUMS\`.
- Or use the container image \`ghcr.io/vouch-protocol/sidecar\`.

The sidecar reads one policy file, \`vouch-policy.json\`, which says what it may sign. Save this next to the binary. Its one rule lets the sidecar's own DID sign one action:

\`\`\`json
{
  "version": 1,
  "rules": [
    {
      "did": "did:web:localhost",
      "allow": [
        {
          "action": "submit_claim",
          "target": "claim:HC-001",
          "resource": "https://insurance.example.com/claims/HC-001"
        }
      ]
    }
  ]
}
\`\`\`

(With an identity saved by \`vouch init\`, \`vouch policy init --signer --action submit_claim\` writes one for you. \`vouch policy check\` tells you if a file is right.)

Run it locally with a placeholder DID:

- It listens on localhost only by default, so you don't need to open your firewall.
- \`VOUCH_KEY=ephemeral\` (or \`--key ephemeral\`) gives it a throwaway key for this run.
- It finds \`./vouch-policy.json\` on its own.
- Once you've run \`vouch init\`, plain \`vouch-sidecar\` signs as that saved identity.

\`\`\`bash
VOUCH_KEY=ephemeral ./vouch-sidecar --did did:web:localhost --port 8877
\`\`\`

\`\`\`powershell
.\\vouch-sidecar.exe --did did:web:localhost --port 8877 --key ephemeral
\`\`\`

Optional flags:

- \`--policy\` - the policy file, when it is not \`./vouch-policy.json\` (or set \`VOUCH_POLICY\`)
- \`--key\` - where the signing key is, in place of the saved identity: a key file, \`kms:aws:<key>\`, \`kms:gcp:<key version>\`, or \`ephemeral\`
- \`--verbose\` - detailed startup logs

Other settings live in the policy file's \`signing\` section:

- How long a credential lasts: \`signing.defaultValidity\` (5m) and \`signing.maxValidity\` (1h). A caller can ask for a lifetime up to the maximum by sending \`validSeconds\`, a whole number of seconds above zero.
- Post-quantum signing: \`signing.hybrid\`.
- Asking a person to approve in the browser first: \`signing.consent\`.

## Step 2 - Sign a credential over localhost

Any language can sign by sending a POST request to the sidecar on \`127.0.0.1\`:

\`\`\`bash
curl -X POST http://localhost:8877/sign \\
  -H 'Content-Type: application/json' \\
  -d '{
    "intent": {
      "action": "submit_claim",
      "target": "claim:HC-001",
      "resource": "https://insurance.example.com/claims/HC-001"
    },
    "validSeconds": 300
  }'
\`\`\`

\`\`\`powershell
$body = @{
  intent = @{
    action   = "submit_claim"
    target   = "claim:HC-001"
    resource = "https://insurance.example.com/claims/HC-001"
  }
  validSeconds = 300
} | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri http://localhost:8877/sign -ContentType 'application/json' -Body $body
\`\`\`

The response is the full signed Verifiable Credential. To check it, hand it to your Python or TypeScript verifier with the sidecar's public key:

- Get the key from \`GET http://localhost:8877/pubkey\` or \`/.well-known/did.json\`.
- In Python, pass it as \`public_key=\`. In TypeScript, pass it as the second argument of \`Verifier.verify\`.

## Step 3 - When you are ready to publish

Three things change for production:

1. Replace \`did:web:localhost\` with the DID on your real domain (in the policy rule too).
2. Run the sidecar on your service network, not localhost, and put mTLS or your platform's internal-call auth in front of it.
3. Verifiers stop passing the key. They look up the DID over HTTPS instead.

The signing code in your agent stays the same. Only the sidecar's URL and the DID string change.

## Why a sidecar?

A sidecar keeps the private signing key out of the AI model's process. It works like this:

1. The model asks for a tool call.
2. Your Python or TypeScript code asks the sidecar to sign that call for the agent.
3. The sidecar returns a credential tied to that one action.

So a prompt injection can't steal the key. Even if someone tricks the model into leaking everything it can see, the key was never there. The sidecar on your laptop gives you the same separation you'll have in production.
`,
      },
      {
        id: 'other-languages',
        title: 'Swift, JVM, .NET, C and the browser',
        summary:
          'Use Vouch Protocol from Swift, Java, Kotlin, C#, C, C++, WebAssembly or a microcontroller.',
        body: `
This guide helps you use Vouch Protocol on a platform other than Python, TypeScript or Go. Use it for a phone app, a JVM or .NET service, C or C++ code, a web page, or a small chip.

Every Vouch Protocol SDK runs the same Rust core. The SDKs below wrap it for other platforms, so a credential gets the same answer here as anywhere else.

Pick your platform. Each section installs a package, puts some JSON in canonical form and checks a signature. Canonical form means the JSON is written the same way every time, so the same data always gives the same bytes to sign.

## Swift (iOS and macOS) {#quickstart-swift}

### Install

VouchCore comes through Swift Package Manager, from its own repository, \`vouch-protocol/vouch-swift\`. The native code comes ready-built (an XCFramework on the \`swift-v5.1.1\` release), so you don't build the Rust core yourself.

In Xcode, choose File, then Add Package Dependencies, and paste \`https://github.com/vouch-protocol/vouch-swift.git\`. Or add it to your \`Package.swift\`:

\`\`\`swift
.package(url: "https://github.com/vouch-protocol/vouch-swift", from: "5.1.1"),
// then depend on the product:
.product(name: "VouchCore", package: "vouch-swift"),
\`\`\`

Supports iOS 13+ and macOS 12+.

VouchCore is on the [Swift Package Index](https://swiftpackageindex.com/vouch-protocol/vouch-swift), where you can read its documentation and see which platforms it supports.

### Canonicalize and verify

Everything runs on the device. The \`Vouch\` type gathers the core functions in one easy-to-find place:

\`\`\`swift
import VouchCore

// RFC 8785 (JCS) canonicalization. Byte-identical to every other Vouch Protocol SDK.
let canon = try Vouch.canonicalize(#"{"b":1,"a":2}"#)   // {"a":2,"b":1}

// Verify a Data Integrity proof (eddsa-jcs-2022) on a signed credential.
let ok = try Vouch.verifyProof(signedCredentialJson, publicKey: publicKey)

// Proof plus validity window in one call.
let result = try Vouch.verify(signedCredentialJson, publicKey: publicKey, now: "2026-04-26T10:02:00Z")
\`\`\`

\`Vouch.generateEd25519()\` returns a key pair, and \`Vouch.attachProof(...)\` adds one signature (Ed25519). In 4.4.x it is called \`Vouch.sign(...)\`. VouchCore is a thin layer over the Rust core, so a credential checked on iOS sees exactly the same bytes as every other SDK.

## Java and Kotlin {#quickstart-jvm}

### Install

The Java SDK is on Maven Central. It needs Java 21 or later. With Gradle:

\`\`\`kotlin
// build.gradle.kts
repositories { mavenCentral() }
dependencies { implementation("io.github.vouch-protocol:vouch-core:5.1.1") }
\`\`\`

With Maven:

\`\`\`xml
<dependency>
  <groupId>io.github.vouch-protocol</groupId>
  <artifactId>vouch-core</artifactId>
  <version>5.1.1</version>
</dependency>
\`\`\`

The native library is inside the jar for Linux (x86-64 and arm64), macOS (Intel and Apple silicon) and Windows (x86-64), so you build nothing. On Linux it needs glibc 2.34 or newer on x86-64, and 2.39 or newer on arm64. Alpine Linux is not covered.

If you are changing the SDK itself, build it from a clone of the repository with \`./build-native.sh\` and \`./gradlew test\` in \`sdks/jvm\`. This needs Rust and a JDK.

### Java

The \`Vouch\` class is a thin layer over the core's C interface. Binary values are base64 strings, and credentials and proofs are JSON strings:

\`\`\`java
import com.vouchprotocol.core.Vouch;

String canon = Vouch.canonicalize("{\\"b\\":1,\\"a\\":2}");   // {"a":2,"b":1}
String kp = Vouch.generateEd25519();                       // {seed_b64, public_b64, multikey, did_key}
String signed = Vouch.attachProof(credentialJson, seedB64, didKey + "#key-1", "2026-04-26T10:00:00Z");   // one signature
boolean ok = Vouch.verifyProof(signed, publicB64);
\`\`\`

### Kotlin

Kotlin can call the same Java class. Or it can use the Kotlin binding in the module, which takes \`ByteArray\` keys instead of base64. Both call the Rust core, so the JVM checks exactly the same bytes as every other SDK.

With 5.1.1, Kotlin code that uses that binding sets \`uniffi.component.vouch_core.libraryOverride\` to \`vouch_core_uniffi\` before its first call. The next release finds it by itself. The Java API needs nothing.

\`\`\`kotlin
System.setProperty("uniffi.component.vouch_core.libraryOverride", "vouch_core_uniffi")
\`\`\`

## .NET {#quickstart-dotnet}

### Install

\`\`\`bash
dotnet add package VouchProtocol.Core
\`\`\`

### Canonicalize, sign, verify

The static \`Vouch\` class wraps the Rust core. Binary values are base64 strings, and credentials and proofs are JSON strings:

\`\`\`csharp
using VouchProtocol.Core;

string canon = Vouch.Canonicalize("{\\"b\\":1,\\"a\\":2}");   // {"a":2,"b":1}
string kp = Vouch.GenerateEd25519();
string signed = Vouch.AttachProof(credentialJson, seedB64, didKey + "#key-1", "2026-04-26T10:00:00Z");   // one signature
bool ok = Vouch.VerifyProof(signed, publicB64);
\`\`\`

On an error, the wrapper throws a \`VouchException\` and frees the native memory for you. Its \`Help\` says what to do next, and its \`Code\` has [one fixed word](/help/#refusal-codes) when a chain of grants is the problem. .NET checks exactly the same bytes as every other SDK.

\`AgentIdentity.Verify\` makes its decision on the Rust core. It accepts the agent's own credentials, and those of issuers it trusts. Name a trusted issuer with \`agent.Trust(did, publicKey)\`. The same call is \`trust\` on the JVM, \`trust(did:publicKey:)\` in Swift and \`AgentIdentity::trust\` in C++.

Two more rules: a did:key is accepted only after you've named it there, and a short-lived credential is accepted only once.

A credential can name a status list, the signed file where its issuer cancels credentials. \`Verify\` accepts such a credential only when you hand the list over: fetch it and pass \`StatusCheck.Lists(...)\`. If your own code checks the list, pass \`StatusCheck.ByCaller\`. Without one of the two the answer is \`status_unavailable\`. The same option is \`StatusCheck.lists\` and \`StatusCheck.byCaller()\` on the JVM, \`.lists\` and \`.byCaller\` in Swift, and \`StatusCheck::lists\` and \`StatusCheck::by_caller\` in C++.

A grant the credential comes with can name its own status list. Hand that one over too; a refusal over it starts with \`delegation_\`.

\`AgentIdentity.Load\` brings back a saved identity. The public key must be the seed's, and a did:key must be that key's own. Any other DID is not compared with the key.

## C and C++ {#quickstart-c}

### What you get

These are the C bindings that ship with the Rust core. They call the core itself, so nothing is rewritten. The package gives you:

- \`include/vouch_core.h\`, the header
- \`lib/libvouch_core_uniffi.so\`, the ready-built library
- \`examples/example.c\` with a \`Makefile\`
- a \`CMakeLists.txt\`

Anything that can call C can link against it, including C++ and .NET.

### Build

\`\`\`bash
make run     # compiles example.c against ../lib and runs it
# flags: -I../include  -L../lib -lvouch_core_uniffi
\`\`\`

### Canonicalize and verify in C

Three rules for every call:

- Every value going in or out is a NUL-terminated UTF-8 string: JSON for credentials and proofs, base64 for binary.
- Free every string you get back with \`vouch_string_free\`.
- On an error, a function returns NULL and writes a message into \`err_out\`.

\`\`\`c
#include "vouch_core.h"

char *err = NULL;
char *canon = vouch_canonicalize("{\\"b\\":1,\\"a\\":2}", &err);   // {"a":2,"b":1}
vouch_string_free(canon);

char *res = vouch_verify_proof(signed_credential_json, public_key_b64, &err);  // "true"/"false"
if (res) vouch_string_free(res); else vouch_string_free(err);
\`\`\`

The header also has \`vouch_sign\`, \`vouch_verify\`, delegation, checking the post-quantum (ML-DSA-44) second proof, and revocation lists (BitstringStatusList). A credential checked from C sees exactly the same bytes as every other SDK.

## Text rules in C++, .NET and Java {#native-text-rules}

A call that sends text holding a zero character stops with a clear error. In .NET and Java, text that holds half of a character pair is refused too. Java sends text to the core as UTF-8 on every computer, and reads answers as JSON only: a key named twice in one object is refused.

## Browser and Node (WebAssembly) {#quickstart-wasm}

### Install

\`\`\`bash
npm install @vouch-protocol-official/core-wasm
\`\`\`

This is the Rust core compiled to WebAssembly, so it runs in a browser or Node. Binary values are base64 strings, and credentials and proofs are JSON strings.

### Browser

\`\`\`js
import init, * as core from '@vouch-protocol-official/core-wasm';
await init(); // fetches the .wasm next to the module

core.canonicalize('{"b":1,"a":2}');   // {"a":2,"b":1}
const kp = JSON.parse(core.generateEd25519());
const signed = core.attachProof(JSON.stringify(myCredential), kp.seed_b64, kp.did_key + '#key-1', '2026-04-26T10:00:00Z');
const ok = core.verifyProof(signed, kp.public_b64);   // true
\`\`\`

### Node.js (ESM)

Node can't fetch the .wasm file the way a browser does, so pass its bytes to \`init\`.

Making keys and post-quantum (ML-DSA) signing also need a secure random number source. Under Node ESM, make Web Crypto global first. Checking a credential doesn't need it.

\`\`\`js
import init, * as core from '@vouch-protocol-official/core-wasm';
import { readFileSync } from 'fs';
import { createRequire } from 'module';
import { webcrypto } from 'node:crypto';
if (!globalThis.crypto) globalThis.crypto = webcrypto as Crypto;
const require = createRequire(import.meta.url);
const wasmPath = require.resolve('@vouch-protocol-official/core-wasm/vouch_core_wasm_bg.wasm');
await init({ module_or_path: readFileSync(wasmPath) });
\`\`\`

Save it as an \`.mjs\` file, or as a \`.js\` file in a package with \`"type": "module"\`. It uses top-level \`await\` and \`import\`, which need that.

With the Next.js App Router, call \`init()\` in a client component before using the API. The WebAssembly build checks exactly the same bytes as every other SDK.

## Microcontrollers (Raspberry Pi Pico, ESP32-C3) {#microcontrollers}

A microcontroller is a tiny chip with no operating system. The Rust core builds for one too, so the chip can check a credential before it acts. All it needs is a heap (memory it can hand out while running).

\`\`\`toml
[dependencies]
vouch-core = { version = "4", default-features = false, features = ["alloc"] }
\`\`\`

\`\`\`bash
rustup target add thumbv6m-none-eabi riscv32imc-unknown-none-elf
cargo build --release --manifest-path core/vouch-core/Cargo.toml --no-default-features --features alloc --target thumbv6m-none-eabi
\`\`\`

On the chip it can:

- verify credentials
- check grants
- check robot commands

A few things to know:

- The chip has no clock to ask, so you pass in the time as an ISO 8601 string.
- Read JSON with \`vouch_core::nesting::parse\`. It refuses anything nested more than 32 levels deep.
- Give the main stack about 48 KiB.

Some parts stay in the full build and return an error on a board: random numbers, the system clock and reading gzip status lists. From 5.1.0, the maths behind fading trust, orbit positions and radio beam checks runs on a board too, with the same answer as on every other platform. Writing a status list works on a board too. The [microcontroller guide](https://github.com/vouch-protocol/vouch/blob/main/docs/microcontrollers.md) has the full list, the measured stack and flash sizes, and a small example that builds for both chips.
`,
      },
      {
        id: 'shared-names',
        title: 'One name in every language',
        summary:
          'The name of each thing in every SDK, and which signatures each signing call makes.',
        body: `
Every Vouch Protocol SDK now uses one name for one thing. If you know the name in Python, you can find it in TypeScript, Go, C++, .NET, Java and Swift. Each language spells it its own way (\`trusted_root\` in Python, \`trustedRoot\` in TypeScript), but it is the same word.

## Trusted roots {#shared-names-rules}

An empty list trusts nobody. \`trusted_root=[]\` names no trusted root, so a credential with a chain of grants is refused. With no trusted root at all, such a credential is refused too.

The identity chain check (\`verify_identity_chain\`) takes both: \`trusted_root\` is the one root you trust, and \`pinned_keys\` is a map of keys you already hold. They are two different things, so you can give both. A pinned key only tells the check which key goes with a DID. It never makes that DID trusted. So a did:web agent whose key you pinned is found, and a chain of grants on its action must still start at \`trusted_root\`. Every SDK gives the same answer here. This is separate from \`trust.keys\` in a guard policy. There, a key you keep does make that DID a trusted caller.

## The names {#shared-names-table}

| What it is | Python | TypeScript | Go | C++, .NET, Java, Swift |
|---|---|---|---|---|
| Who may start a chain of grants, in verify | \`trusted_root\` | \`trustedRoot\` | \`WithTrustedRoot\` | the \`trustedRoot\` option of \`verifyWithKeys\` (C++ \`trusted_root\`, .NET \`TrustedRoot\`) |
| Who may issue the first credential, in the fleet check | \`trusted_root\` | \`trustedRoot\` | \`TrustedRoot\` | .NET \`VerifyDelegatedChainOptions.TrustedRoot\`, Swift \`trustedRoot:\`; Java and C++ pass it by position |
| Keys you already hold, in the identity chain check | \`pinned_keys\` | \`pinnedKeys\` | \`PinnedKeys\` | none |
| Build a credential that says who an agent is | \`build_agent_identity_credential\` | \`buildAgentIdentityCredential\` | \`BuildAgentIdentityCredential\` | none; the Rust core has \`build_agent_identity_credential\` |
| What verify tells you about an accepted credential | \`vouch.CredentialPassport\` (new at the top level) | \`CredentialPassport\` | \`CredentialPassport\` | none |
| Sign an intent with post-quantum signatures too | \`sign_post_quantum\` | \`signPostQuantum\` | \`SignPostQuantum\` | none |
| Add those signatures to a finished credential | \`attach_proof_set\` | \`attachProofSet\` | \`AttachProofSet\` | none |
| Which post-quantum signatures to make | \`post_quantum_suites\` | \`postQuantumSuites\` | \`PostQuantumSuites\` | none |
| Ask a helper for post-quantum signatures | \`post_quantum\` | \`postQuantum\` | none | none |
| Verify with keys you hold | \`verify\` with \`public_key=\` | \`verify\` with a key | \`VerifyWith\` with \`WithPublicKey\` | \`verifyWithKeys(credential, options)\` (C++ \`verify_with_keys\`, .NET \`VerifyWithKeys\`) |
| The grant you sign under | \`parent_credential\` | \`parentCredential\` | none | none |
| Memory of used credentials | \`MemoryReplayStore\`, \`RedisReplayStore\`, \`ReplayStore\`, \`ReplayStoreError\`, \`ReplayStoreFullError\` | \`MemoryReplayStore\`, \`ReplayStore\`, \`ReplayStoreError\` | \`MemoryReplayStore\`, \`ReplayStore\` | none |
| The answer of verify | \`valid\`, \`reason\` | \`valid\`, \`reason\`; the type \`VerifyOutcome\` | \`Valid\`, \`Reason\` | none |
| How long to wait for the sidecar | \`timeout_seconds\` | \`timeoutSeconds\` | none | none |
| Make an SLH-DSA key pair | \`generate_slhdsa128_keypair\` | \`generateSLHDSA128KeyPair\` | \`GenerateSLHDSA128KeyPair\` | \`generateSlhdsa128\` (C++ \`generate_slhdsa128\`, .NET \`GenerateSlhdsa128\`) |
| Add one signature to a finished credential | \`build_proof\` returns the proof | \`attachProof\` | \`AttachProof\` | \`attachProof\` (C++ \`attach_proof\`, .NET \`AttachProof\`) |
| Options of a proof set | none | \`BuildProofSetOptions\` | \`BuildProofSetOptions\` | none |
| Error from the core | none | none | none | Swift \`VouchError\`; C++ \`VouchError\` |
| Version of the TypeScript SDK | none | \`VERSION\` now says the package's own version | none | none |

\`timeoutSeconds\` is seconds in both languages.

In the fleet check, a trusted root named by its DID alone works only for a did:key, because a did:key carries its own key. Give any other root's key in the map, for example \`{"did:web:yourcompany.com": key}\`. You can name a root by its DID alone in Python, TypeScript, .NET and Swift. All four answer the same way: a did:web root with no key, a did:key whose key does not read back, or text that is not a DID at all, is refused with "a trusted root given without its key must be an Ed25519 did:key: give its key too, a fleet root is always a key you hold". A value that is not text, a list or a map, such as a number, raises a TypeError in Python and TypeScript. In both, a set of DIDs works the same as a list. In Go, Java and C++ the fleet check takes the map of keys only.

The options of \`verifyWithKeys\` have the same names in C++, .NET, Java and Swift, each in its own spelling: \`publicKeyB64\` (required), \`mldsaPublicKeyB64\`, \`slhdsa128PublicKeyB64\`, \`now\`, \`clockSkewSeconds\` (30), \`trustedRoot\` (nobody) and \`requirePostQuantum\` (false). Swift drops \`B64\` and takes raw bytes.

\`\`\`python
# Python
ok, passport = vouch.verify(credential, trusted_root="did:web:yourcompany.com")
\`\`\`

\`\`\`ts
// TypeScript
const result = await verify(credential, undefined, { trustedRoot: 'did:web:yourcompany.com' });
\`\`\`

\`\`\`go
// Go
ok, passport, err := signer.VerifyWith(cred, signer.WithTrustedRoot("did:web:yourcompany.com"))
\`\`\`

\`\`\`csharp
// .NET
Vouch.VerifyWithKeys(credentialJson, new VerifyOptions { PublicKeyB64 = key, TrustedRoot = "did:web:yourcompany.com" });
\`\`\`

## Which signatures each call makes {#shared-names-signatures}

Vouch Protocol has three signatures: Ed25519 (today's signature), ML-DSA-44 and SLH-DSA (the two post-quantum ones). Each one is a separate proof on the credential. A credential with more than one is a proof set.

| Call | Signatures it makes |
|---|---|
| \`sign\`, \`AgentIdentity.sign\`, \`delegate\` | Ed25519 and ML-DSA-44, and SLH-DSA too when the signer holds that key. \`post_quantum=False\` makes Ed25519 alone |
| \`sign_post_quantum\`, \`signPostQuantum\`, \`SignPostQuantum\` | Ed25519 and ML-DSA-44, and SLH-DSA too when the signer holds that key. \`post_quantum_suites\` can pick ML-DSA-44, SLH-DSA or both |
| \`attach_proof_set\`, \`attachProofSet\`, \`AttachProofSet\` | the same as \`sign_post_quantum\`, on a finished credential |
| \`attachProof\` | one signature (Ed25519). It replaces any proof already there, so a proof set is dropped. Python's \`build_proof\` returns the Ed25519 proof for you to add |
| Go \`AttachHybridProof\` | Ed25519 and ML-DSA-44, never SLH-DSA. Use \`AttachProofSet\` for SLH-DSA |
| \`sign_dual\`, \`signDual\`, \`SignDual\` | Ed25519 and ML-DSA-44. In TypeScript and Go, SLH-DSA too when you pass that key |
| \`sign_proof_set\`, \`signProofSet\`, \`SignProofSet\` | Ed25519, with ML-DSA-44, SLH-DSA or both, for the keys you give |
| \`IssueCredential\` (C++, .NET, Java, Swift) | Ed25519 and the post-quantum proofs for the keys you give (\`postQuantum\` is on by default) |
| \`build_agent_identity_credential\` | one signature (Ed25519) |
| The sidecar's \`/sign\` and \`/sign/hybrid\` | Ed25519 and ML-DSA-44 (both by default), and SLH-DSA too when the identity holds that key. \`signing.hybrid: false\` makes \`/sign\` Ed25519 alone |

A verifier always needs the Ed25519 proof. Every other proof on the credential must check out too. By default it also needs the post-quantum proof. When you hand over an ML-DSA-44 or SLH-DSA key, or the issuer's DID document publishes one, that proof is required even if you opted out.

## Names that look alike and stay apart {#shared-names-apart}

Some names look the same but do different things, so each keeps its own name:

- \`default_expiry_seconds\` is set once on an identity, and used when a credential names no lifetime. \`valid_seconds\` is the lifetime of one credential. Both stay.
- \`verify_dual\` and \`verify_proof_set\` keep their names in every language.
- \`vouch.verify\` is the full check. \`Vouch.Verify\` in .NET, Java and Swift checks one key you give, with no status check and no memory of used credentials.
- \`agent.trust(did, key)\` accepts an issuer. A trusted root may start a chain of grants.
- \`Passport\` belongs to the old token format. \`CredentialPassport\` is what verify returns.
`,
      },
    ],
  },
  {
    id: 'identity-and-signing',
    title: 'Identity and keys',
    description:
      'Give an agent its own name, keep its keys safe, add a post-quantum key, use one identity on all your devices, and tie your agents to a root a verifier already trusts.',
    articles: [
      {
        id: 'did-management',
        title: 'DIDs and keys',
        summary:
          'Pick a kind of DID, store its keys, choose which one signs, and rotate keys.',
        body: `
This guide helps you choose how your agent is named and where its keys live. Use it when you set up an agent, move it to a server, or change its keys.

A DID is the agent's name, a string like \`did:web:agent.example.com\`. Behind it sits a public key that anyone can use to check what the agent signs.

## did:web, did:key and did:webvh

There are three kinds you can use:

**did:web** points at a file on your website, the DID Document, at \`https://{domain}/.well-known/did.json\` (a path under the domain works too). Verifiers fetch it over HTTPS. It suits production agents that belong to an organisation, because your domain is what people trust.

**did:key** holds the public key inside the name itself. Nothing to host, nothing to look up. It suits short-lived agents, or agents with no organisation behind them.

**did:webvh** is did:web with a history. The domain serves a signed log of every key change, in place of one file. It suits issuers whose verifiers should see how the keys changed over time. See [Issuing as a did:webvh DID](/help/#issue-did-webvh) and [Verifying a did:webvh Issuer](/help/#verify-did-webvh).

All three are well-established DID methods, and Vouch Protocol supports each one directly.

## How a proof names its key

Every proof says which key signed it, in a field called \`verificationMethod\`.

- **did:key** credentials name their key the way the did:key method does: the key value goes after the \`#\`. So \`did:key:z6Mk...\` signs as \`did:key:z6Mk...#z6Mk...\`. Verifiers also accept \`#key-1\`, the name used before 4.3.0. Any other name for a did:key's Ed25519 proof is refused.
- **did:web** and **did:webvh** name the \`#key-1\` entry of their DID document.
- Post-quantum proofs name \`#key-2\` (ML-DSA-44) and \`#key-3\` (SLH-DSA), for every DID method.

Key files keep their format. Only the name in the proof follows these rules.

Each proof also carries a copy of the credential's \`@context\`, as the eddsa-jcs-2022 standard describes. The signer adds it for you. Proofs signed before 4.3.0 have no copy, and they still verify.

## Key storage

\`vouch init\` saves the identity as a sealed file in \`~/.vouch/keys\`. The \`vouch\` commands, \`vouch.sign_tools\` and the sidecar all read that folder.

The key that opens the file is a small random lock, and your computer's own vault keeps it:

- **macOS:** the Keychain.
- **Windows:** DPAPI, the encryption Windows ties to your user account. The file also gets an access list that lets only you in.
- **Linux:** the TPM chip through \`systemd-creds\` (systemd 256 or newer), else your desktop keyring (GNOME Keyring, KWallet) through \`secret-tool\`.

So there is no passphrase to type, and the file opens for you, on this computer only. A copy on a stolen disk or in a backup opens nowhere else. Every SDK saves the same way, in this order: the passphrase you pass; no lock at all with \`--no-passphrase\` (or \`plain\`); the OS vault; \`VOUCH_KEY_PASSPHRASE\`. With none of these, nothing is saved and the message says what to do.

**Keep a backup.** A vault-locked file is lost with this computer or your user account. Export it once and keep that file somewhere safe:

\`\`\`bash
vouch keys convert --from-keystore did:key:z6Mk... --out my-key.json
\`\`\`

**No vault?** CI, containers and servers with no desktop session usually have none. Set \`VOUCH_KEY_PASSPHRASE\`, or better, give the service its key through \`VOUCH_KEY\` from the platform's secret store. \`VOUCH_VAULT\` picks one vault by name (\`keychain\`, \`dpapi\`, \`systemd-creds\`, \`secret-service\`), or \`none\` for no vault. A vault you name that says no is an error: the save never falls back to another one.

**On a Mac,** the Keychain trusts the program that saved the lock. The first time another program opens it (Go or .NET after Python saved it, say), macOS asks you once to allow it. Over SSH there is no one to ask, so the call fails with a message, and it gives up after a minute.

Files saved before this change, plain or with a passphrase, still open as they are.

In Python, \`AgentIdentity()\` makes an identity and saves it the same way. With no vault and no \`VOUCH_KEY_PASSPHRASE\`, it keeps the identity in memory and says so. \`AgentIdentity(persist=False)\` keeps it in memory. \`agent.save()\` writes it to the same \`~/.vouch/keys\` folder, so the CLI and the sidecars find it. \`agent.save(password=...)\` locks it with a passphrase. In TypeScript the vault is reached through the \`vouch-sidecar\` binary (\`npx vouch-sidecar-ts\` gets it).

For servers, use the cloud key helpers in \`vouch/keys/kms.py\`:

- AWS KMS (via boto3)
- Google Cloud KMS (via google-cloud-kms)
- Local identity file, locked with a passphrase

Azure Key Vault doesn't offer Ed25519 keys, so it can't sign these credentials. See [Connecting Your KMS](/help/#kms-integration).

## Which identity is used

- **One saved identity:** every \`vouch\` command, \`vouch.sign_tools\` and the sidecar use it.
- **Several:** name the one to use with \`--did\` or \`VOUCH_DID\`. If you name none, the command refuses and lists them.
- **Locked by the OS vault:** nothing to set. If the vault is locked (a locked keyring, say), unlock it and try again.
- **Locked with a passphrase:** set \`VOUCH_KEY_PASSPHRASE\` to open it.

## Pointing a service at a key: VOUCH_KEY

\`VOUCH_KEY\` is the one environment variable that names a signing key. Use it when a service should sign with a key from somewhere other than the keystore folder. It takes one of these forms:

- a path to a key file
- \`kms:aws:<key>\` or \`kms:gcp:<key version>\`, a key held in a cloud KMS
- the key itself, written inline: a private Multikey, a private JWK, or the text of a key file
- \`ephemeral\` or \`ephemeral:<domain>\`, a throwaway key for this run. It's used only when you ask for it, never as a quiet fallback.

With \`VOUCH_KEY\` unset, the keystore folder is used. That's \`$VOUCH_DIR/keys\`, which is \`~/.vouch/keys\` unless you set \`VOUCH_DIR\`. \`VOUCH_DID\` says which identity in it. \`keyring:<did>\` is gone: the identity stays in the keystore folder and only its lock goes to the vault.

\`VOUCH_DIR\`, \`VOUCH_KEY\` and \`VOUCH_GRANT\` can start with \`~\`. \`~/vouch\` is the folder \`vouch\` in your home folder. \`~name/vouch\` is the folder \`vouch\` in the home folder of the user \`name\`, in Python and Go. The TypeScript SDK can look up only the user it runs as, so for another user give the full path, such as \`/home/name/vouch\`.

\`vouch init --env\` prints the \`export VOUCH_DID=...\` and \`export VOUCH_KEY=...\` lines for the identity you saved.

There is one key file format: JSON with an \`id\` and a \`verificationMethod\` list of W3C Multikey entries (each with a \`secretKeyMultibase\`). If you have an older key, convert it once. That covers a JWK, an identity file, a keystore identity, or a key an earlier release kept in the keyring:

\`\`\`bash
vouch keys convert old-key.jwk --did did:web:agent.example.com --out agent-key.json
vouch keys convert --from-keyring did:web:agent.example.com --out agent-key.json
\`\`\`

The old key stays where it was. Delete it once the new file works.

Sometimes the identity can't be used: several are saved and none is named, it's locked and no passphrase is set, or the file is damaged. Then a call through \`vouch.sign_tools\` doesn't run. It raises \`SigningRefusedError\`, and the message says why. An OpenAI Agents SDK \`FunctionTool\` answers the model with that message instead.

- \`vouch.autosign.identity_problem()\` returns that reason ("no identity is saved: run \`vouch init\`" when there is none), or \`None\` when an identity was found. When looking for the identity fails, a signed call is refused with that error in its message, and \`identity_problem()\` returns "looking for the identity failed (...)". The next look comes two seconds later.
- \`current_credential()\` is \`None\` after a call that couldn't be signed.

## New keys and key files {#key-files}

Python, TypeScript and Go refuse a private key file that other users can read or change (on every system but Windows), and print the fix:

\`\`\`bash
chmod 600 path/to/key.json
\`\`\`

Making a key in a script? \`vouch init --yes\` locks the new key with \`VOUCH_KEY_PASSPHRASE\` when that is set. \`--no-passphrase\` saves it without one, and asks nothing.

### Load the key file into the signer {#load-key-file}

New in 5.0.0: \`Signer(private_key=...)\` also takes a key file. That is the \`agent.key.json\` the MCP demo setup writes, or the file \`vouch init --no-passphrase\` writes in \`~/.vouch/keyfiles\`. \`vouch init\` prints its path after \`Key file:\`. Give \`Signer\` the path, and leave \`did\` out, because the file names it. If the file holds a post-quantum key, \`signer.sign_post_quantum(...)\` signs with it.

\`\`\`python
from pathlib import Path
from vouch import Signer

signer = Signer(private_key=Path("agent.key.json"))  # the DID comes from the file
\`\`\`

Only you may be able to read the file. If other users can read or change it, it is refused, and the message shows the \`chmod 600\` that fixes it. \`Signer\` also takes the file's text, say from a secret store, but then it has no file to check.

A wrong DID, a locked identity file or a post-quantum key from another identity is refused with a message that says why. A damaged file is refused too.

An identity whose lock is in the OS vault, or that is locked with a passphrase, has no key file. Its file is the one \`vouch init\` printed after \`Identity saved to:\`, in \`~/.vouch/keys\`. Open it by its path: \`from vouch.keys import load_identity_file\`, then \`Signer.from_keypair(load_identity_file(path))\`, adding the passphrase for one saved with a passphrase. \`path\` is that file's full path.

Giving \`Signer\` a key file is Python only for now. In TypeScript, \`readKeyFile\` reads a key file's text. The other SDKs read key files through \`VOUCH_KEY\`, which takes the file's path or its text, or the saved identity. Every key in the file comes along, so the agent goes on signing with both.

## Key rotation

How you rotate depends on where the key lives.

**With a cloud key** (AWS KMS or Google Cloud KMS), the sidecar reads the key once, when it starts. So:

1. Publish the new public key in your DID document.
2. Point the alias at the new key, or name the new key version.
3. Restart the sidecar.

**With local keys,** \`RotatingKeyProvider\` takes turns through the keys you give it:

\`\`\`python
from vouch.keys.kms import RotatingKeyProvider, KeyConfig

provider = RotatingKeyProvider(
  keys=[
    KeyConfig(private_key_jwk=current_jwk, did="did:web:agent.example.com", key_id="2026-q4"),
    KeyConfig(private_key_jwk=next_jwk, did="did:web:agent.example.com", key_id="2027-q1"),
  ],
  rotation_interval_hours=24,
)
signer = provider.get_signer()
\`\`\`

How it picks a key:

- It moves to the next key every \`rotation_interval_hours\` (24 by default). After the last key, it starts again from the first.
- A key that sets both \`valid_from\` and \`valid_until\` is used whenever the current time falls inside that window.

Whichever key is active signs as \`<did>#key-1\`. So the \`#key-1\` entry in your DID document must hold the public key of the key that's signing right now. The \`key_id\` values are labels for your own records and for the \`on_rotation\` callback. They don't appear in the credential.

Removing a key takes up to five minutes to reach every verifier. The guards (the FastAPI \`RouteGuard\`, the Hasura webhook, the MCP guard and the others) keep each did:web DID document they fetch for 300 seconds. So a guard that fetched your document just before you removed a key can still accept that key for up to five minutes. In Go, your fetch function decides how long a document is kept, so keep it for at most 300 seconds too.

If a key leaked, remove it from the DID document and also revoke the credentials it signed. Or restart the guards so they forget what they kept.
`,
      },
      {
        id: 'open-saved-identity',
        title: 'Open a saved identity',
        summary:
          'Open the identity vouch init saved, or sign with a key held somewhere else.',
        body: `
This guide helps you use the identity you already have. Use it when you ran \`vouch init\` once and now want your program to sign with the same key.

## One line to open it

\`\`\`python
from vouch import AgentIdentity

agent = AgentIdentity.load()   # the identity \`vouch init\` saved on this computer
print(agent.did)
\`\`\`

With several identities saved, name one with \`AgentIdentity.load(did=...)\` or \`VOUCH_DID\`. A locked one opens with \`VOUCH_KEY_PASSPHRASE\`. \`AgentIdentity.load(private_key_jwk, did)\` still opens a key you hold.

In TypeScript, set \`VOUCH_KEY\` to a key file or an inline key, and get a signer for it:

\`\`\`typescript
import { signerFromVouchKey } from '@vouch-protocol-official/sdk';

const signer = signerFromVouchKey();   // null when VOUCH_KEY is not set
\`\`\`

## In other languages

Go \`signer.LoadAgentIdentity\`, Rust \`sdk::AgentIdentity::load_saved\`, C++ \`vouch::AgentIdentity::load\`, .NET \`AgentIdentity.Load\`, Java \`AgentIdentity.load\`, Swift \`AgentIdentity.load()\`. They follow \`VOUCH_KEY\`, \`VOUCH_DID\` and \`VOUCH_KEY_PASSPHRASE\`, and ask you to choose when several are saved. An identity whose lock is in the OS vault opens in each of them with nothing to type, and \`Save()\` with no passphrase puts a new lock there.

New in 5.0.0: \`AgentIdentity\` in Python, these names in Go, Rust, C++, .NET, Java and Swift, and \`AgentIdentity.from_backend\`.

## A key held somewhere else {#key-elsewhere}

The key can stay in a cloud key service, a hardware key or another process. You give the public key and a function that signs.

\`\`\`python
from vouch import AgentIdentity

# public_key is your Ed25519 public key, sign asks your key service to sign the bytes
agent = AgentIdentity.from_backend("did:web:agent.example", public_key, sign)
# A key held elsewhere signs with Ed25519 alone, so say so.
credential = agent.sign(action="read", target="crm", resource="customers/1", post_quantum=False)
\`\`\`

\`\`\`typescript
import { Signer } from '@vouch-protocol-official/sdk';

const signer = Signer.fromBackend('did:web:agent.example', publicKey, sign);
\`\`\`

The names: Python \`AgentIdentity.from_backend\` and \`Signer.from_backend\`, TypeScript \`Signer.fromBackend\`, Go \`signer.NewBackend\`, Rust \`sdk::AgentIdentity::from_backend\`, C++ \`vouch::AgentIdentity::from_backend\`, .NET \`AgentIdentity.FromBackend\`, Java and Swift \`AgentIdentity.fromBackend\`. Every credential is checked against the public key before you get it. This kind of identity cannot sign post-quantum or save itself, because the key is not here.
`,
      },
      {
        id: 'issue-did-webvh',
        title: 'did:webvh: issue and verify',
        summary:
          'Make a did:webvh identity, host its log, sign with it, and check its credentials.',
        body: `
This guide helps you sign as a did:webvh DID, and check credentials from someone who does. Use it when your verifiers should be able to see the full history of an issuer's keys.

## What you get

A did:webvh DID is yours for as long as you hold its key. It lives on your domain as one file, a log called \`did.jsonl\`. Think of it as a diary of your keys: the first entry is the key you make here. Credentials you sign are checked against the key the log lists.

## From the command line

\`\`\`bash
vouch init --webvh example.com
vouch did-log --out did.jsonl
\`\`\`

1. \`vouch init --webvh\` makes a new key and a did:webvh DID for it, and saves both the same way \`vouch init\` does. It prints the DID and the address the log must be served from, here \`https://example.com/.well-known/did.jsonl\`.
2. \`vouch did-log\` writes that log.
3. Upload \`did.jsonl\` to that address.

Now \`vouch sign\` signs as your new DID. Add \`--did\` when you keep more than one identity.

The domain can carry a port or a path:

- \`vouch init --webvh example.com:8443/agents\` serves the log from \`https://example.com:8443/agents/did.jsonl\`. Its DID is \`did:webvh:QmYinDC2yVSPhH5TJgEJBmn4eH1tMaMHjBZGvifxUV3Xjr:example.com%3A8443:agents\`. Inside the DID, the colon before the port is written \`%3A\`. The \`Qm...\` part is different for every key.
- \`vouch init --webvh example.com/agents/billing\` serves it from \`https://example.com/agents/billing/did.jsonl\`. Its DID is \`did:webvh:QmbYhi9bksfi2ynH7B4jSnT8YC9mj1RnHNcPPAwTMY4qDV:example.com:agents:billing\`. A path is handy on a shared host or a project site.

Use the exact DID, as printed, wherever a command asks for one (\`--did\`, \`vouch trust\`).

The domain follows the did:webvh rules:

- It has two or more parts, like \`example.com\`.
- It's written in plain ASCII. A name with other letters goes in its \`xn--\` form (\`xn--mnchen-3ya.de\` for \`münchen.de\`), and the command tells you if you give the other form.
- It's never an IP address or \`localhost\`.
- Write \`--webvh\` as plain text. \`%XX\` escapes are refused.

Run \`vouch init --webvh\` again for the same log address, and it keeps the identity already there and prints the log address. That holds however you spell the domain (\`example.com\`, \`EXAMPLE.com\`, \`example.com:443\` or \`example.com/\`).

The key is an Ed25519 key, and the log lists it as \`#key-1\`. There's no post-quantum key at the start. Adding one takes a later log entry, which other did:webvh tools can write (see "Changing keys later").

## Test before you host

The log is fetched over HTTPS only, and \`localhost\` isn't allowed as a did:webvh location. So a local web server can't stand in for the real address. Hand the verifier the log file instead. On the command line, \`--did-log\` reads a log file that isn't hosted yet:

\`\`\`bash
vouch sign hello > cred.json
vouch verify cred.json --did-log did.jsonl
\`\`\`

On the machine that made the identity, plain \`vouch verify cred.json\` also works. It uses the hosted log when it can fetch one, and the log saved next to the identity when nothing is hosted yet. It tells you which one it used.

## In Python

\`\`\`python
import vouch
from vouch import Signer
from vouch.did import webvh as did_webvh

keys = vouch.generate_identity()
did, log = did_webvh.create_log(
    keys, "example.com", mldsa_public_key=keys.mldsa_keypair()[0]   # listed as #key-2
)
keys.did = did
print(did)                               # a new DID each run: did:webvh:<SCID>:example.com
print(did_webvh.did_webvh_to_url(did))   # https://example.com/.well-known/did.jsonl

signer = Signer.from_keypair(keys)
credential = signer.sign(
    intent={"action": "read", "target": "ledger", "resource": "https://bank.example.com/ledger"}
)

# Until did.jsonl is online, hand the log to the verifier yourself.
ok, passport = vouch.verify(credential, did_log_fetcher=lambda url: log)
print(ok, passport.issuer == did)           # True True
\`\`\`

\`create_log\` takes a key and a domain:

- The key can be an Ed25519 private key, a \`Signer\`, a key pair from \`generate_identity\`, or a private JWK.
- The domain can have an optional \`path=\`.

Once the log is served at its address, \`vouch.verify(credential)\` fetches it on its own.

To test before you host, pass \`did_log_fetcher=\`, a function that takes the URL and returns the log bytes. This one serves a local file:

\`\`\`python
import vouch
from vouch import Signer
from vouch.did import webvh as did_webvh

keys = vouch.generate_identity()
did, log = did_webvh.create_log(
    keys, "example.com", mldsa_public_key=keys.mldsa_keypair()[0]   # listed as #key-2
)
keys.did = did
with open("did.jsonl", "wb") as f:       # the file you would host
    f.write(log)

signer = Signer.from_keypair(keys)
intent = {"action": "read", "target": "ledger", "resource": "https://bank.example.com/ledger"}

def read_local_log(url):
    print("asked for", url)
    with open("did.jsonl", "rb") as f:
        return f.read()

credential = signer.sign(intent=intent)
ok, passport = vouch.verify(credential, did_log_fetcher=read_local_log)
print(ok, passport.issuer == did)

# A credential can be used once, so a second check of the same one is refused.
ok, passport = vouch.verify(credential, did_log_fetcher=read_local_log)
print(ok)

# For repeated checks while testing, turn replay protection off.
for _ in range(2):
    ok, passport = vouch.verify(credential, did_log_fetcher=read_local_log, replay_store=False)
    print(ok)
\`\`\`

It prints:

\`\`\`
asked for https://example.com/.well-known/did.jsonl
True True
asked for https://example.com/.well-known/did.jsonl
False
asked for https://example.com/.well-known/did.jsonl
True
asked for https://example.com/.well-known/did.jsonl
True
\`\`\`

A credential can be used once, so checking the same one a second time is refused. Sign a new credential for each check, or pass \`replay_store=False\` while you test.

## What the log says

The log has one entry. In it:

- \`updateKeys\` is your key. It's the key allowed to sign the next entry.
- \`portable\` is false, so the DID stays on this domain.
- The DID document inside lists the same key as \`#key-1\` under \`assertionMethod\`. That's the key credentials are checked with.

## Creating one from any language {#create-did-webvh}

Every language can make a new did:webvh identity. It writes and signs the first entry of the history log for your Ed25519 key. You get back the new DID and the \`did.jsonl\` bytes to host. The same key, domain, path and time give the same DID and the same bytes in every language.

In Python:

\`\`\`python
import vouch
from vouch.did import webvh

keys = vouch.generate_identity()
did, log = webvh.create_log(keys, "example.com", path="agents/billing")

print(webvh.did_webvh_to_url(did))   # where to host the log
print(did.split(":", 3)[3])          # the domain and path inside the DID
\`\`\`

It prints:

\`\`\`text
https://example.com/agents/billing/did.jsonl
example.com:agents:billing
\`\`\`

In TypeScript:

\`\`\`typescript
import { createDidWebvhLog, didWebvhToUrl, generateIdentity } from '@vouch-protocol-official/sdk';

const key = await generateIdentity();
const { did, log } = createDidWebvhLog(key.privateKeyJwk, 'example.com', 'agents/billing');
console.log(didWebvhToUrl(did)); // https://example.com/agents/billing/did.jsonl
// Upload the bytes in log to that address.
\`\`\`

In other languages:

| Language | Call |
|---|---|
| Go | \`signer.CreateDIDWebVHLog(seed, "example.com", nil, time.Now())\` |
| Rust | \`did_webvh::create_log(&seed, "example.com", CreatePath::None, now)\` |
| C++ | \`vouch::create_did_webvh_log(seed, "example.com")\` |
| .NET | \`DidWebvh.CreateLog(seed, "example.com")\` |
| Java | \`DidWebvh.createLog(seed, "example.com")\` |
| Swift | \`DidWebvh.createLog(seed: seed, domain: "example.com")\` |

On the command line, \`vouch init --webvh example.com\` does the same (see above). Later changes to the log, such as a new key, are made with the DIF did:webvh tools.

## Changing keys later

Vouch Protocol writes the first entry. To add entries later (a new key, pre-rotation or switching the DID off), use the did:webvh tools listed at [didwebvh.info](https://didwebvh.info). Sign the new entry with the key in \`updateKeys\`. Vouch Protocol checks the longer log the same way.

See also: [Verifying a did:webvh Issuer](/help/#verify-did-webvh)

## Verifying a did:webvh issuer {#verify-did-webvh}

### What you are checking

A did:webvh DID is a did:web DID with a signed history. In place of one JSON file, the domain serves a log called \`did.jsonl\`, with one line per change.

- Each line is chained to the one before by a hash.
- Each line is signed by a key the line before allowed.

Vouch Protocol reads every line and checks every hash and signature. Then it uses the latest line's \`state\` as the DID document. If any line is wrong, the whole log is refused.

The log lives at \`https://{domain}/.well-known/did.jsonl\`, or at \`https://{domain}/{path}/did.jsonl\` when the DID has path parts. Nothing else is hosted.

Checking a credential from a did:webvh issuer works like did:web. The key the proof names must be listed under \`assertionMethod\` in the latest state. If that state lists an ML-DSA-44 key, the post-quantum proof is required too.

About the examples below: the Python one makes its own one-entry log, so it runs anywhere \`vouch-protocol\` is installed. The TypeScript and Go ones read the example log in the repository's \`test-vectors/did-webvh/\` folder, so they need a source checkout (\`git clone https://github.com/vouch-protocol/vouch\`). None of them touch the network.

### Verify from the command line

\`vouch verify cred.json\` checks a did:webvh credential. On the machine that made the identity with \`vouch init --webvh\`, it uses the hosted log when it can fetch one, and the log saved next to the identity when nothing is hosted yet. It tells you which one it used.

To check against a log file that isn't hosted yet, pass it (you can repeat the option):

\`\`\`bash
vouch verify cred.json --did-log did.jsonl
\`\`\`

When no log can be read, the refusal names the URL the log must be hosted at, and three ways to fix it:

- host the log there
- give the check the log file with \`--did-log\`
- pass the issuer's public key with \`--key\`

When a log file doesn't verify, the message says why.

\`vouch trust example.com\` means \`did:web:example.com\`. The command reminds you that a did:webvh issuer is trusted by its exact DID.

The log is fetched over HTTPS only, and \`localhost\` isn't allowed as a did:webvh location. To test from Python before you host, pass \`did_log_fetcher=\` (see "Issuing as a did:webvh DID").

### Python

\`\`\`python
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from vouch.did import webvh as did_webvh

# Make a one-entry log to work with (a fixed key and time, so the output is the same every run).
key = Ed25519PrivateKey.from_private_bytes((1).to_bytes(32, "big"))
did, log = did_webvh.create_log(key, "example.com", now=datetime(2026, 11, 30, tzinfo=timezone.utc))
print(did)

# Offline: you hand over the bytes, nothing is fetched.
result = did_webvh.verify_did_webvh_log(did, log)
print(result.document.id == did)
print(result.metadata["versionId"])
print(result.document.raw["assertionMethod"])

# A log that does not belong to this DID is refused with a stable code.
try:
    did_webvh.verify_did_webvh_log(did, log.replace(b"example.com", b"example.org"))
except did_webvh.DIDWebVHError as err:
    print(err.code, "-", err.text)

RECORD = did_webvh.MemoryVersionRecord()  # make it once, keep it for good
result = did_webvh.resolve_did_webvh_sync(did, record=RECORD, fetch=lambda url: log)
print(RECORD.get(did))
\`\`\`

It prints these lines, the same every run because the key and the time are fixed:

\`\`\`
did:webvh:QmNU5r3GMZvrtMR1MPGfKppWawc4FioihhShG747UxEYSY:example.com
True
1-QmSuf1zPUyNToDs1TVDuaFJoYhZqp6LUZYMJbVCRXihcVK
['did:webvh:QmNU5r3GMZvrtMR1MPGfKppWawc4FioihhShG747UxEYSY:example.com#key-1']
invalidDid - the SCID is not the hash of the first entry
1-QmSuf1zPUyNToDs1TVDuaFJoYhZqp6LUZYMJbVCRXihcVK
\`\`\`

\`did_webvh.resolve_did_webvh_sync(did)\` fetches the log over HTTPS. It follows no redirects, talks to public addresses only, caps the size and has one deadline. Here \`fetch=\` hands over the local copy. Leave it out to fetch over HTTPS.

The record remembers the newest version seen. With it, a log that later comes back shorter, or with a different history, is refused. That stops someone serving you an old copy. Make the record once and pass the same one every time, as the last lines of the example do.

\`vouch.verify(credential)\` and \`Verifier\` (including \`await Verifier.averify(...)\`) do all of this for you when the issuer is a did:webvh DID. They keep one record for the whole program (\`did_webvh.DEFAULT_RECORD\`). Two options:

- \`did_webvh_record=\` uses your own record, for example one store shared by several servers.
- \`did_log_fetcher=\` hands over the log yourself, as in \`vouch.verify(credential, did_log_fetcher=lambda url: log)\`. A log from your own fetcher is checked in full every time.

A state they've checked is reused for up to five minutes, or less when the log's \`ttl\` asks. That holds only while the record has seen nothing newer. \`Verifier.averify\` resolves did:webvh the same way as \`Verifier.verify\`.

When a verifier sees a log that ends by switching the DID off (a deactivation), it records that version. After that, the older copy of the log is refused.

If you write your own record object and share it between servers, its \`put\` must keep the higher version (compare, then set), as \`MemoryVersionRecord\` does. The library also reads the record again just before it puts, and never moves it back.

Every limit on a log is a whole number from 1 to 2^53 - 1. \`WebvhLimits(max_bytes=...)\` can go up to 5 MiB, and \`max_line_bytes\` can be raised too (a line is never longer than the log). The other limits can't go past their defaults.

The robotics handshake reads the did:webvh domain for its domain trust policy. It does not fetch the log.

### TypeScript

\`\`\`typescript
import { readFileSync } from 'node:fs';
import { resolveDidWebvh, verifyDidWebvhLog, DidWebvhError, MemoryVersionRecord } from '@vouch-protocol-official/sdk';

const did = 'did:webvh:QmcVV8gJhTXGJBjbTmpfeuUS1GrHyUr8ntX7u4kePMGiFy:example.com';
const log = readFileSync('test-vectors/did-webvh/example.jsonl');

// A stub fetcher hands back local bytes. Leave it out and the SDK fetches over HTTPS.
const record = new MemoryVersionRecord();
const result = await resolveDidWebvh(did, { fetch: async () => log, record });
console.log(result.document.id === did, result.metadata.versionId);

try {
  verifyDidWebvhLog(did, new TextEncoder().encode(log.toString().replace('example.com', 'example.org')));
} catch (err) {
  if (err instanceof DidWebvhError) console.log(err.code, '-', err.message);
}
\`\`\`

\`verify(credential)\` resolves did:webvh issuers on its own. To control where the log comes from, pass \`verify(credential, { fetchDidLog: async (url) => bytes })\`.

### Go

The Go verifier fetches nothing unless you give it a fetcher. The same fetcher serves the offline check and the credential check:

\`\`\`go
package main

import (
	"fmt"
	"os"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func main() {
	did := "did:webvh:QmcVV8gJhTXGJBjbTmpfeuUS1GrHyUr8ntX7u4kePMGiFy:example.com"
	log, err := os.ReadFile("test-vectors/did-webvh/example.jsonl")
	if err != nil {
		panic(err)
	}

	// The fetcher decides how the log is fetched. This one returns local bytes.
	fetch := func(url string) ([]byte, error) {
		fmt.Println("fetching", url)
		return log, nil
	}

	record, _ := signer.NewMemoryVersionRecord(1000)
	res, err := signer.ResolveDIDWebVH(did, fetch, record, time.Now(), signer.DIDWebVHOptions{})
	if err != nil {
		panic(err)
	}
	fmt.Println(res.Document["id"] == did, res.Metadata.VersionID)

	// Credentials from did:webvh issuers verify with the same fetcher.
	// ok, passport, err := signer.VerifyWith(credential, signer.WithDIDLogFetcher(fetch))
}
\`\`\`

\`signer.VerifyDIDWebVHLog(did, log, time.Now(), signer.DIDWebVHOptions{})\` checks log bytes you already have. A refusal is a \`*signer.DIDWebVHError\` with \`Code\`, \`Text\` and \`Entry\` (the log line at fault).

### Trusted roots and error codes

A did:webvh trusted root is the exact DID, SCID included: \`vouch trust did:webvh:Qm...:example.com\`. A bare domain always means its did:web, never a did:webvh DID.

The error codes are \`invalidDid\`, \`notFound\`, \`unsupported\`, \`deactivated\`, \`tooLarge\`, \`timeout\` and \`fetchFailed\`.

Vouch Protocol reads \`did:webvh:1.0\` logs that:

- have no witnesses
- belong to DIDs that stay at one location
- use domains written in ASCII (a name with other letters in its \`xn--\` form)

Any other log gets the code \`unsupported\`.

See also: [Issuing as a did:webvh DID](/help/#issue-did-webvh) and [What is did:webvh and when should I use it?](/faq/#concepts)
`,
      },
      {
        id: 'hybrid-pq',
        title: 'Post-quantum signing',
        summary:
          'Sign with two proofs so your credentials stay safe once quantum computers can break Ed25519.',
        body: `
This guide helps you add a post-quantum proof to your credentials. Use it when your credentials need to stay trustworthy for years, past the day a quantum computer could forge today's signatures.

Here's how it works. Each credential carries two separate proofs: the everyday Ed25519 one, and an ML-DSA-44 one that quantum computers can't break. Think of a door with two locks. Both must open for the credential to be accepted.

The [post-quantum demo](/demos/post-quantum/) shows this in your browser, with throwaway keys.

## Install dependencies

Python:

\`\`\`bash
pip install vouch-protocol
\`\`\`

ML-DSA runs on the Rust core inside the wheel, so there is nothing else to install and no compiler is needed.

TypeScript: it comes with \`@vouch-protocol-official/sdk\`. Nothing to add.

Go: the sidecar already includes what it needs (Cloudflare's circl library).

## Sign

Python:


\`\`\`python
import vouch
from vouch import Signer, generate_identity

keys = generate_identity("agent.example.com")
signer = Signer.from_keypair(keys)   # carries both keys
signed = signer.sign(
    action="submit_claim",
    target="claim:HC-001",
    resource="https://insurance.example.com/claims/HC-001",
)

# Check it. The verifier needs the ML-DSA-44 key as well as the Ed25519 key.
# A did:web DID lists it in its DID document; for a local check, pass it.
ok, passport = vouch.verify(
    signed,
    public_key=keys.public_key_jwk,
    mldsa_public_key=signer.public_key_mldsa(),
)
\`\`\`

New in 5.0.0: if your key is in a key file, load it with \`Signer(private_key=Path("agent.key.json"))\` (\`from pathlib import Path\`). The file names the DID. See [Load the key file into the signer](/help/#load-key-file), which also covers the other SDKs.

TypeScript (save it as a \`.mts\` file, because it uses top-level \`await\`). \`signPostQuantum\` is new in 6.0.0; on 5.4.1 use \`signHybrid\`:

\`\`\`ts
import { AgentIdentity, verify } from '@vouch-protocol-official/sdk';

// A new identity holds both keys.
const agent = await AgentIdentity.create('agent.example.com');

const signed = await agent.signer.sign({
  intent: {
    action: 'submit_claim',
    target: 'claim:HC-001',
    resource: 'https://insurance.example.com/claims/HC-001',
  },
});

const result = await verify(signed, agent.signer.getPublicKeyJwk(), {
  mldsaPublicKey: agent.signer.publicKeyMLDSA(),
});
\`\`\`

\`sign\` makes the Ed25519 proof and the ML-DSA-44 proof by default, and adds an SLH-DSA proof when the signer holds that key (see below). \`sign_post_quantum\`, \`signPostQuantum\` and \`SignPostQuantum\` are still there when you want to choose the post-quantum proofs.

A new \`AgentIdentity\` holds a post-quantum key from the start, and the key is saved with the identity. If an identity has no post-quantum key, signing says so and tells you how to add one: \`agent.add_post_quantum_key()\` in Python, or \`vouch init --did <did> --add-post-quantum-key\`.

Go sidecar: it signs both proofs by default. For Ed25519 only, set \`"signing": {"hybrid": false}\` in its policy file. If the identity is an older one with no post-quantum key, run \`vouch init --did <did> --add-post-quantum-key\` first.

## What the wire format looks like

The credential's \`proof\` field is an array of two Data Integrity proofs:

\`\`\`json
{
  "proof": [
    {
      "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
      "type": "DataIntegrityProof",
      "cryptosuite": "eddsa-jcs-2022",
      "verificationMethod": "did:web:agent.example.com#key-1",
      "proofPurpose": "assertionMethod",
      "proofValue": "z<base58btc(ed25519_sig)>"
    },
    {
      "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
      "type": "DataIntegrityProof",
      "cryptosuite": "mldsa44-jcs-2024",
      "verificationMethod": "did:web:agent.example.com#key-2",
      "proofPurpose": "assertionMethod",
      "proofValue": "u<base64url-nopad(mldsa_sig)>"
    }
  ]
}
\`\`\`

This is called a proof set. Each proof signs the same document on its own, so each one checks out on its own. Both must check out for the credential to be accepted.

The two proof values are written differently, and the first letter tells you which:

- \`eddsa-jcs-2022\` uses base58btc. The value starts with \`z\`.
- \`mldsa44-jcs-2024\` uses base64url with no padding. The value starts with \`u\`. That's the encoding the W3C Quantum-Resistant Cryptosuites specification defines.

Decode each one by that first letter.

The earlier \`mldsa44-jcs-2026\` name still verifies. The earlier composite \`hybrid-eddsa-mldsa44-jcs-2026\` proof, which glued both signatures into one value, is refused by every verifier as of 4.0. The verifier answers "a proof uses an unsupported cryptosuite". Issue those credentials again as a proof set.

## A third proof: SLH-DSA

A proof set can also carry an \`slhdsa128-jcs-2024\` proof. SLH-DSA (here SLH-DSA-SHA2-128s, from FIPS 205) is a post-quantum signature built only on hashing. It can sit next to the ML-DSA-44 proof or take its place.

- The Ed25519 proof is always there, and every proof in the set must check out.
- The SLH-DSA key sits in the \`#key-3\` slot. Its Multikey is base64url (it starts with \`u\`), the form the W3C Quantum-Resistant Cryptosuites draft uses.
- Its signature is big, so the credential grows by about 10.5 KB.

To use it:

1. Add the key with \`vouch init --domain <your domain> --add-post-quantum-key --slh-dsa\`.
2. Publish it with \`vouch did-document\`.

A signer that holds the key adds the third proof on its own. To choose the post-quantum proofs by name, pass \`post_quantum_suites=\` to \`sign_post_quantum\` in Python, \`postQuantumSuites\` to \`signPostQuantum\` in TypeScript, or \`PostQuantumSuites\` in Go's \`SignOptions\`.

A verifier that wants particular suites names them in \`vouch-policy.json\`:

\`\`\`json
{
  "version": 1,
  "credential": { "requireSuites": ["eddsa-jcs-2022", "mldsa44-jcs-2024"] }
}
\`\`\`

A credential missing one of the named suites is refused with "the credential's proofs do not include a required cryptosuite". Leave the setting out and nothing changes.

A policy can also fix an issuer's post-quantum keys next to its Ed25519 key, in \`trust.keys\`:

\`\`\`json
{
  "version": 1,
  "trust": {
    "keys": {
      "did:web:agent.example.com": { "ed25519": "z6Mk...", "mldsa": "u...", "slhdsa128": "u..." }
    }
  }
}
\`\`\`

A key fixed here checks that suite's proof, and the issuer's credentials must then carry that proof. ML-DSA and SLH-DSA Multikeys start with \`u\`. The Ed25519 one starts with \`z\`.

## Verifier modes

- **A classical-only verifier** reads the \`proof\` list and checks the \`eddsa-jcs-2022\` proof. That suits a verifier that doesn't handle ML-DSA-44 yet, and it stays correct because that proof stands on its own. With Vouch Protocol, such a verifier sets \`require_post_quantum=False\`.
- **A post-quantum-only verifier** checks the \`mldsa44-jcs-2024\` proof the same way.
- **Vouch Protocol verification** checks both proofs, and accepts the credential when both pass.

In Python, \`vouch.verify(credential, mldsa_public_key=...)\` checks the whole proof set.

- Leave the key out, with no key in the issuer's DID document, and the answer is not valid ("no ML-DSA-44 key to check the post-quantum proof with").
- Pass only the Ed25519 key and \`vouch.verify\` gives the same answer. \`Verifier.verify\` raises \`MissingMLDSAKeyError\` instead.
- An ML-DSA signature checked with a key of the other size says so, for example "the ML-DSA proof is ML-DSA-65 and the issuer's ML-DSA key is ML-DSA-44".

In TypeScript, pass \`mldsaPublicKey\` to \`Verifier.verify\`.

The verifier also stops downgrades, where someone strips the post-quantum proof off. A credential with only the classical proof is refused by default. It is refused even with the opt-out when any of these is true:

- you supply an ML-DSA-44 key
- you require the post-quantum profile
- the issuer's DID document publishes an ML-DSA-44 key

**Servers in Go** need a function that fetches DID documents: \`signer.WithGuardDIDDocumentFetcher(fetch)\`. Python and TypeScript servers fetch them by themselves.

## Job cards, yeses and stops

Job cards, yeses and stops carry both signatures by default, Ed25519 first and then ML-DSA-44. The card names your ML-DSA key in \`policy.job.mldsaPublicKey\`. Your yes to a waiting call (\`vouch job approve\`) and your stop (\`vouch revoke <card file>\`) carry both too. In code, \`job_card\`, \`sign_job_approval\` and \`sign_job_stop\` do this for you.

A guard checks them with your pinned keys, so pin both in its policy's \`trust.keys\`. \`vouch job\` prints the exact pin line to copy:

\`\`\`json
"trust": {"keys": {"did:key:z6Mk...": {"ed25519": "z6Mk...", "mldsa": "u..."}}}
\`\`\`

The pin is the key. A card that names another key is refused with \`job_no_card\`, and so is a card that lost a signature. A yes or a stop like that counts for nothing. The key the card names for itself counts only when the guard opts out with \`"credential": {"requirePostQuantum": false}\`.

### Helper calls

Helper calls carry both signatures. \`helper\` gives a new helper both keys, and its grant names them. \`sign_call\` (\`signCall\` in TypeScript) signs with both. The job card names the lead agent's keys in the same way when you make it for the agent itself, \`to=agent\`, or for the line that \`vouch whoami --keys\` prints.

The only setup is your own pin, with both keys, as shown above. The guard reads every other key from the card and from the grants under it.

A helper made with 5.0.0, or a card for a DID alone, names no second key. The guard refuses such calls, and its log says whose key is missing and what to make again.

An agent with a \`did:web\` or \`did:webvh\` name publishes its keys in a DID document: when your server cannot get that document, the call is refused, unless you pin both of the agent's keys. An answer that is not the agent's own document is always refused, also when both keys are pinned. A \`did:webvh\` log that fails its checks, or that says the DID is deactivated, is refused in the same way.

To take one signature instead, set \`"credential": {"requirePostQuantum": false}\` in the policy, make the card for the agent's DID alone, and pass \`post_quantum=False\` to \`helper\` and \`sign_call\`.

A call can also fail because the policy has no ML-DSA key for a \`did:key\` it trusts. The guard's log line then says so and shows the \`trust.keys\` entry to add. The caller is not told.

### Records: two signatures, by default

These records carry two separate signatures, Ed25519 and ML-DSA, and a check
needs both: audit exports, heads and human oversight records, outcome records,
log tree heads, budgets, reputation records, capability grants, announced
intents, executions and vetoes, decision records, inference provenance, code
attribution, authority states, tool descriptors, conformance receipts,
integration answers, Amnesia attestations and the record beside a signed
picture (its \`.vouch\` file). This is in every language.

\`\`\`python
from vouch import Signer, generate_identity
from vouch.accountability.audit_trail import AuditTrail, signed_export, verify_export

signer = Signer.from_keypair(generate_identity(domain="agent.example.com"))
trail = AuditTrail()
trail.append("read", actor=signer.get_did(), resource="customers/7", decision="allow")

export = signed_export(trail, signer)
ok, reasons = verify_export(export, signer)
print(ok)  # True

# Someone else has only the two public keys. "vouch whoami" prints both.
ed_key, ml_key = signer.get_public_key_multikey(), signer.public_key_mldsa_multikey()
print(verify_export(export, ed_key, mldsa_public_key=ml_key)[0])  # True
\`\`\`

In Python, a check takes the signer, its identity or its DID document in place
of a key, and reads both keys from it. A \`did:key\` name and a bare Ed25519 key
hold no ML-DSA key, so give that key too.

- **Your signer has no ML-DSA key?** Signing stops and says so. Add one with
  \`vouch init --add-post-quantum-key\`, or sign with \`post_quantum=False\`. A
  signer whose key is held elsewhere, such as in a cloud key service, signs with
  \`post_quantum=False\`.
- **The record was made with an older version?** It has one signature, so the check says
  \`post_quantum_required\`. Read it with \`require_post_quantum=False\`. That
  checks the Ed25519 signature alone. On the command line it is
  \`vouch history --no-require-post-quantum\`,
  \`vouch attribute verify --no-require-post-quantum\`,
  \`vouch media verify PICTURE --no-require-post-quantum\`, and for a vitals service
  \`vouch vitals --no-require-post-quantum-states\`.
- **The check says \`mldsa_key_missing\`?** The record has two signatures and you
  gave one key. The signer prints the other with \`vouch whoami --mldsa-key\`.

An ML-DSA key that only the record names never counts. If a key lookup fails,
the record is refused.

Every language signs and checks this way (new in 5.1.0, npm SDK 6.1.0). The
setting has each language's own spelling:

| Language | Give the second key | Read a record with one signature | Sign with one |
|---|---|---|---|
| Python | \`mldsa_public_key=\` | \`require_post_quantum=False\` | \`post_quantum=False\` |
| TypeScript | \`mldsaPublicKey\` | \`requirePostQuantum: false\` | \`postQuantum: false\` |
| Go | \`signer.RecordChecking{MLDSAPublicKey: key}\` | \`signer.RecordChecking{RequirePostQuantum: signer.Bool(false)}\` | \`signer.RecordSigning{PostQuantum: signer.Bool(false)}\` |
| Rust | \`SecondSignature::with_key(key)\` | \`SecondSignature::ed25519_alone()\` | \`OneSignature(&signer)\` |
| C++ | \`mldsa_public_key\` | \`require_post_quantum = false\` | \`post_quantum = false\` |
| .NET | \`mldsaPublicKey\` | \`requirePostQuantum: false\` | \`postQuantum: false\` |
| Java | \`new RecordChecking().mldsaPublicKey(key)\` | \`new RecordChecking().requirePostQuantum(false)\` | \`false\` for \`postQuantum\` |
| Swift | \`mldsaPublicKey\` | \`requirePostQuantum: false\` | \`postQuantum: false\` |

Functions that take JSON use \`mldsaSecretKey\` and \`mldsaPublicKey\` to sign,
\`mldsaPublicKey\` to check, and \`"postQuantum": false\` or
\`"requirePostQuantum": false\` to choose one.

### Heartbeats, live passes and job counts

These carry both signatures too: heartbeats and the requests for job passes, live passes, session proofs, the answers of a vitals service that counts job cards, and reports of refused tries. Each side checks the second signature with a key it already knows, never with one the message brings. The heartbeat guide has the lines to use.

### What stays Ed25519

The entries of a did:webvh log carry one signature. The did:webvh standard
allows nothing else there, so other tools would refuse a log with a second one.
The [v1.0 spec](https://identity.foundation/didwebvh/v1.0/) says the
allowed cryptosuites for log entries are "exactly \`eddsa-jcs-2022\`", and
that any other "MUST cause the entry to be rejected". The DID document inside the log can still list your ML-DSA
key, and your credentials are then checked with both. To protect the log itself,
announce your next keys ahead of time as hashes (\`nextKeyHashes\`): then a broken
key alone can't add an entry. Vouch Protocol checks this.

### The vitals counter

The vitals counter takes your pins too: \`vouch vitals --counter --mldsa-key DID=KEY\`, or \`VitalsCounter(..., owner_keys={did: {"ed25519": ..., "mldsa": ...}})\` in Python. With a pin, your card, reads and family codes are checked with both keys. Calls under a card are counted only for an owner pinned this way, and the counter warns at start-up about an owner with no ML-DSA pin.

## Each proof names the issuer

In a set of proofs, every proof must name the credential's issuer. This holds in the two checks for a set of proofs too: \`verify_proof_set\` and \`verify_dual\` in Python, \`verifyProofSet\` and \`verifyDualProof\` in TypeScript, and \`VerifyProofSet\` and \`VerifyDualProof\` in Go.

## DID Document layout

An agent using the post-quantum profile publishes both keys in its DID Document:

\`\`\`json
{
  "id": "did:web:agent.example.com",
  "verificationMethod": [
    { "id": "...#key-1", "type": "JsonWebKey2020", "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519", "x": "..." } },
    { "id": "...#key-2", "type": "Multikey", "publicKeyMultibase": "u..." }
  ],
  "assertionMethod": ["...#key-1", "...#key-2"]
}
\`\`\`

The ML-DSA-44 key uses the registered key-type code \`mldsa-44-pub\` (\`0x1210\`). Each proof names its own key, and the verifier uses the key that proof names. That key must be listed under \`assertionMethod\`.

## Size and performance

| Property | Ed25519 only | Ed25519 and ML-DSA-44 |
|---|---|---|
| Signature size | 64 bytes | 2,484 bytes |
| Credential size (typical) | ~1 KB | ~4.5 KB |
| Sign time (laptop) | ~0.3 ms | ~0.8 ms |
| Verify time (laptop) | ~0.6 ms | ~5 ms |

## ML-DSA-65

ML-DSA-65 is a stronger, bigger size of the same signature. Pick it when you make the identity: \`vouch init --post-quantum-suite mldsa65-jcs-2024\`. Its cryptosuite is \`mldsa65-jcs-2024\`. ML-DSA-87 is refused until the W3C draft defines it.

An identity saved before 5.0 has to be made again. \`vouch init\` says so and prints the command, \`vouch init --replace-old-identity\`. It keeps the old file with \`.before-5.0\` added to its name.

A credential with the proof set is too big for most HTTP header limits, so send it in the request body (Specification §13.4).
`,
      },
      {
        id: 'cross-device-identity',
        title: 'One identity on many devices',
        summary:
          'Give each device its own key and a grant from your main identity, and recover from shares if you lose them.',
        body: `
This guide helps you use one identity across your phone, laptop and servers. Use it when you want every device to act as you, without copying your main key onto each one.

## The idea

1. Each device makes its own key and keeps it on the device.
2. Your main identity, the root, signs a permission slip for each device. This slip is a delegation grant, and it says what the device may do.
3. A verifier follows any device's action back to your trusted root.

Lose a device and you revoke it. Lose all of them and you rebuild the root from recovery shares. What moves between devices is permission, never a key.

Think of a family car. Each driver has their own key, and the owner can cancel one key without changing the lock for everyone.

See it in the browser: the [interactive demos](/demos/identity/#enrollment) show a device acting on a grant, getting revoked, and a root rebuilt from shares.

## Enroll a device

Each device makes its own key. The root grants that device's DID a limited set of actions.


\`\`\`python
from vouch import AgentIdentity
from vouch.identity.fleet import enroll_device

root = AgentIdentity("alice.example")
trusted_root = {root.did: root.public_key_jwk}

phone = AgentIdentity()  # a did:key minted on the phone
grant = enroll_device(
    root,
    device_did=phone.did,
    action="charge",
    target="api.bank",
    resource="https://api.bank/invoices",
)

# Each credential carries two proofs: Ed25519 and post-quantum ML-DSA.
# The verifier pins each ML-DSA key (a did:key names the Ed25519 key alone).
mldsa_keys = {who.did: who.signer.public_key_mldsa_multikey() for who in (root, phone)}
\`\`\`

## Sign and verify

The device signs with its own key and attaches the grant. A verifier checks the whole chain back to the trusted root, both proofs on every credential.

\`\`\`python
from vouch.identity.fleet import verify_delegated_chain

action = phone.sign(
    action="charge", target="api.bank",
    resource="https://api.bank/invoices/42", parent_credential=grant,
)
result = verify_delegated_chain(
    [grant, action], trusted_root=trusted_root, mldsa_key_resolver=mldsa_keys.get
)
assert result.ok
\`\`\`

## Revoke a lost device

Keep track of devices with a \`DeviceRegistry\`, and revoke one when it's lost. Its actions stop verifying. Your other devices carry on as before.

\`\`\`python
from vouch.identity.fleet import DeviceRegistry

registry = DeviceRegistry()
registry.enroll(phone.did, grant)
registry.revoke(phone.did)

result = verify_delegated_chain(
    [grant, action],
    trusted_root=trusted_root,
    revoked=registry.is_revoked,
    mldsa_key_resolver=mldsa_keys.get,
)
assert not result.ok
\`\`\`

(\`result.code\` is new in 5.0.0; not in 4.4.1.)

When a chain is refused, \`result.reason\` says why, and \`result.code\` has one fixed word for it. Here it is \`delegation_revoked\`. See [the list of codes](/help/#refusal-codes).

## Recover the root

Split the identity into shares, and any set number of them (the threshold) brings it back. Say 3 shares with a threshold of 2. Give the shares to people you trust, or keep them in separate places. Fewer than the threshold reveal nothing.

The shares carry the whole identity: the DID, the Ed25519 key, any other keys (such as the ML-DSA-44 post-quantum key in \`#key-2\`), and a check value. Shares start with \`vouch-recovery-2:\`.

\`\`\`python
from vouch.identity.recovery import split_identity, recover_identity
from vouch.keys import KeyManager

keys = KeyManager().load_identity("did:web:root.example", password)
shares = split_identity(keys, threshold=2, shares=3)      # give one to each guardian

# Later, on a new device, any 2 bring it back, post-quantum key included.
recovered = recover_identity([shares[0], shares[2]])
KeyManager().create_identity(recovered, password)
\`\`\`

Which DID you get back:

- \`recover_identity(shares, did=...)\` names the identity when the shares carry no DID.
- Shares from before the \`vouch-recovery-2:\` format don't hold the DID, so pass the DID to recover them.
- \`vouch-recovery-2:\` shares made without a DID, with no DID passed in, give the identity's did:key.

The same helpers in other languages:

- **TypeScript:** \`splitIdentity({ privateKeyJwk, did, additionalKeys }, { threshold, shares })\` makes the shares, and \`recoverIdentity(shares)\` returns the key, the DID and \`additionalKeys\`.
- **Go:** \`signer.SplitBackup\` and \`signer.RecoverBackup\` handle the whole identity. The older \`SplitIdentity\` and \`RecoverIdentity\` make shares of the seed only.
- **Rust core:** \`recovery::split_backup\` and \`recover_backup\`, and \`recovery_json::split_identity_keys\` and \`recover_identity\`. For \`vouch-recovery-2:\` shares made without a DID, \`recover_backup\` leaves \`did\` as \`None\`, while \`recovery_json::recover_identity\` and the bindings give the did:key.
- **Bindings:** \`recovery_split_identity_keys\` and \`recovery_recover_identity\`. That's \`RecoverySplitIdentityKeys\` and \`RecoveryRecoverIdentity\` in .NET, \`recoverySplitIdentityKeys\` and \`recoveryRecoverIdentity\` in JVM and Swift, and \`vouch_recovery_split_identity_keys\` and \`vouch_recovery_recover_identity\` in C.

Recovery checks what you give it. These are refused, with a clear error:

- too few shares ("this backup needs N shares")
- a damaged or altered share
- shares from two different backups
- a DID that disagrees with the shares
- a share at index 0, a threshold below 2, line breaks inside a share, and sloppy base64

Spaces and line breaks around a share are fine.

Shares made before the \`vouch-recovery-2:\` format still recover the Ed25519 key when you pass the DID. For checked shares, use \`split_identity\`. \`split_secret\` and \`combine_shares\` work on raw bytes.

Fewer shares than the threshold reveal nothing about the keys. When splitting, it checks that the ML-DSA-44 private key matches its public key (with no post-quantum library needed). It refuses a key that doesn't match, or the same key given twice.

Every SDK (Python, TypeScript, Go, JVM, .NET, C, Swift) exposes the same helpers. See the runnable example in \`examples/cross_device_identity.py\`.

## Signing with several custodians (FROST) {#threshold-signing}

### The idea

Use this when no single person or machine should be able to sign alone. Think of a bank vault that needs two of three managers to open it.

Threshold signing (here FROST, for Ed25519) splits a key among several custodians. Any set number of them (the threshold) can sign together. The full private key never exists in one piece, not even while signing.

The result is a normal Ed25519 signature, so it checks out exactly like any other Vouch Protocol credential.

Every SDK (Python, TypeScript, Go, JVM, .NET, C, Swift) uses the same audited \`frost-ed25519\` code, the Zcash Foundation's RFC 9591 implementation. So every language gives byte-identical results.

This differs from recovering the root above. Recovery rebuilds a key once, when you choose to restore it. Threshold signing never rebuilds the key at all, and it's meant for everyday signing.

See it in the browser: the [interactive demo](/demos/identity/#threshold-signing) shows custodians signing together, and the same signature checking out whoever signed.

### Generate a threshold identity

A dealer makes \`max_signers\` key shares and one group public key. Any \`min_signers\` of the shares can sign together. This makes a new identity built for threshold signing. It doesn't turn an existing single-key Ed25519 identity into one.

\`\`\`python
from vouch.identity import threshold

generated = threshold.generate_key(min_signers=2, max_signers=3)
# generated.shares: distribute one KeyShare to each custodian
# generated.group_public_key: the identity's public key
\`\`\`

### Sign with a threshold of custodians

Signing takes three rounds: each custodian commits, each signs its share, and the shares are combined. \`ThresholdSigner\` runs all three in one call, for a coordinator that holds enough shares.

Pass it straight to \`Signer.from_backend\`. The rest of the Signer, and every verifier, can't tell a threshold signed it.

\`\`\`python
from vouch import Signer
from vouch.identity.threshold import ThresholdSigner

threshold_signer = ThresholdSigner(generated.shares[:2], generated.group_public_key)

signer = Signer.from_backend(
    did="did:web:agent.example",
    public_key=generated.group_public_key.public_key_jwk,
    sign=threshold_signer.sign,
)
# Threshold keys are Ed25519, so say so.
credential = signer.sign(action="read", target="t", resource="https://x/y", post_quantum=False)
\`\`\`

### Verify

Nothing changes for the verifier. The combined signature is a normal Ed25519 signature, so any Vouch Protocol verifier checks it like a single-key credential:

\`\`\`python
from vouch import Verifier

valid, _ = Verifier.verify(
    credential, public_key=generated.group_public_key.public_key_jwk, require_post_quantum=False
)
assert valid
\`\`\`

When custodians sit on separate devices and never share one process, each device calls \`threshold.commit\`, \`threshold.sign_share\` and \`threshold.aggregate\` itself. They pass commitments and shares over the network, in place of one \`ThresholdSigner\` holding every share.

## Try it yourself {#try-identity}

The [cross-device identity demo](/demos/identity/) shows this step by step in your browser. To do the same on your own machine, install with \`pip install vouch-protocol\` (release 5.0.0 or later), then save this as a file and run it with Python. It's [examples/demos/identity.py](https://github.com/vouch-protocol/vouch/blob/main/examples/demos/identity.py), which runs on every change to the repo.

{{demo-snippet:identity}}
`,
      },
      {
        id: 'root-of-trust',
        title: 'A root of trust for agents',
        summary:
          'Trust one root, let it recognise issuers, and check any agent by following a short chain back to it.',
        body: `
This guide helps you set up a root of trust: one identity that stands behind all your agents. Use it when verifiers want to know who owns an agent and what model it runs, on top of which key signed.

## Why a root of trust

A self-issued Vouch Protocol credential rests on whatever the agent says about itself: a domain with \`did:web\`, or a public key with \`did:key\`. That proves the same key signed. It doesn't say who stands behind the agent, what model it runs, or who owns it.

A root of trust adds that. Think of a country, its passport offices and the passports they issue.

1. A verifier picks one root to trust, up front. This is called pinning the root.
2. The root recognises issuers.
3. A recognised issuer ties an agent's DID to real facts about it.
4. A verifier checks any agent by following a short chain back to the root it already trusts.

There's no outside certificate authority and no central list of agents to look up.

Your agent's own \`vouch init\` identity stays the same. The root adds to it. Use it when a verifier wants identities backed by a named authority.

## The three credentials

All three are ordinary Verifiable Credentials. Each carries the two proofs Vouch Protocol uses everywhere else: Ed25519 (\`eddsa-jcs-2022\`) and post-quantum ML-DSA (\`mldsa44-jcs-2024\`).

1. **Root of Trust** (\`VouchRootOfTrust\`): the root issues it about itself. The verifier pins the root DID.
2. **Recognized issuer** (\`RecognizedIssuerCredential\`): the root issues it. It names an issuer, what that issuer may do (\`recognizedActions\`: \`issueAgentIdentity\`, \`issueRobotIdentity\`), and points back to the root (\`recognizedIn\`).
3. **Agent identity** (\`AgentIdentityCredential\`): a recognised issuer issues it about some other DID. It ties the agent's DID to facts such as owner, model and capability class.

An \`AgentIdentityCredential\` is different from an \`AgentIdentity\`: it is a credential an authority signs about an agent identity. \`build_agent_identity_credential\` makes one; it does not make an \`AgentIdentity\` object. It carries both proofs. An issuer whose key is held elsewhere signs with \`post_quantum=False\`, and the verifier then accepts it with \`require_post_quantum=False\`.

## Build a chain in Python

\`\`\`python
from vouch.identity.root_of_trust import (
  generate_did_key_identity, build_root_of_trust,
  build_recognized_issuer, build_agent_identity_credential, verify_identity_chain,
)
from vouch import Signer

# Stand up a root (self-issued).
root_keys = generate_did_key_identity()
root = Signer.from_keypair(root_keys)
root_cred = build_root_of_trust(root, name="Example Machine Identity Root")

# The root recognizes an issuer.
issuer_keys = generate_did_key_identity()
issuer = Signer.from_keypair(issuer_keys)
recognized = build_recognized_issuer(
  root, issuer_did=issuer.did, recognized_actions=["issueAgentIdentity"],
)

# The recognized issuer vouches for an agent's identity.
agent_keys = generate_did_key_identity()
identity = build_agent_identity_credential(
  issuer, subject_did=agent_keys.did,
  attributes={"owner": "Example Inc.", "model": "claims-assistant-2",
              "capabilityClass": "financial-read"},
)

# A did:key names the Ed25519 key alone. Each signer hands its ML-DSA key
# to the verifier, which pins it.
mldsa_keys = {s.did: s.public_key_mldsa_multikey() for s in (root, issuer)}
\`\`\`

## Verify against the pinned root

\`\`\`python
result = verify_identity_chain(
  identity, recognized,
  trusted_root=root.did,        # the ONE DID this verifier trusts
  root_credential=root_cred,    # optional self-consistency check
  mldsa_keys=mldsa_keys,        # the ML-DSA key of each did:key signer
)
assert result.ok
print(result.agent_did, result.issuer_did, result.root_did)
print(result.attributes)
\`\`\`

The check runs in order:

1. The recognition is signed by the pinned root, and it allows the needed action.
2. The identity is signed by that recognised issuer.
3. If you pass an \`action_credential\` too, the agent signed its own action.

If anything fails, the result says which link broke.

## Offline and revocation

When the root, issuer and agent all use \`did:key\`, the whole chain checks out with no network, because each \`did:key\` carries its public key in its name. For \`did:web\` issuers, fetch the keys over the network or pin them ahead of time.

The recognised-issuer and identity credentials can both carry a \`credentialStatus\` (a BitstringStatusList entry), so you can revoke them:

- Revoke a recognised issuer to stop it vouching for new agents.
- Revoke one identity to retire one agent.

The verifier checks the status as it follows the chain.

## From the command line

Four commands cover every step:

- \`vouch root init\` makes a root and its key.
- \`vouch root recognize\` issues a recognized-issuer credential.
- \`vouch root issue-identity\` issues an agent identity as a recognized issuer.
- \`vouch root verify-chain\` follows an agent identity back to a pinned root. Pin each \`did:key\` signer's ML-DSA key with \`--mldsa-key DID=KEY\`.

Anyone can run \`vouch root init\` and publish the root DID for verifiers to pin. It works the same in Python, TypeScript, Rust and Go, byte for byte, so a chain can mix languages and still check out.

## Enroll once, then verify against a root

For everyday use, two commands do the whole flow. Then checking an action also checks the agent identity behind it.

\`vouch agent enroll\` is for running it yourself. A recognised issuer you hold vouches for an agent DID and writes an identity bundle to a file. The bundle holds everything a verifier needs in one file:

- the agent identity credential
- the recognised-issuer credential, which proves a root recognises the issuer
- an action credential, if you add one

\`\`\`bash
# Attest an agent DID and write a bundle. The issuer must already hold a
# recognition (from 'vouch root recognize') proving a root recognizes it.
vouch agent enroll \\
  --agent-did did:key:z6MkAgent... \\
  --attr owner="Example Inc." --attr model=claims-assistant-2 \\
  --recognition recognition.json \\
  --out identity-bundle.json

# Omit --agent-did to mint a fresh did:key agent identity on the spot.
\`\`\`

\`vouch agent verify\` pins one root DID and checks the whole bundle against it. For \`did:key\`, that works offline. A \`did:key\` names the Ed25519 key alone, so pin each signer's ML-DSA key too (each prints it with \`vouch whoami --mldsa-key\`):

\`\`\`bash
vouch agent verify --bundle identity-bundle.json --root did:key:z6MkRoot... \\
  --mldsa-key did:key:z6MkRoot...=u... --mldsa-key did:key:z6MkIssuer...=u... \\
  --mldsa-key did:key:z6MkAgent...=u...
# Or save the root and the keys once with:
#   vouch trust <root DID> --mldsa-key <DID>=<KEY>
# and leave out --root and --mldsa-key
\`\`\`

In code, \`build_identity_bundle\` packs the pieces and \`verify_bundle\` checks them. One check confirms the agent identity against the pinned root, and any action in the bundle too.

## Try it yourself {#try-root-of-trust}

The [root of trust demo](/demos/root-of-trust/) shows this step by step in your browser. To do the same on your own machine, install with \`pip install vouch-protocol\`, then run these commands in a terminal. It's [examples/demos/root-of-trust.sh](https://github.com/vouch-protocol/vouch/blob/main/examples/demos/root-of-trust.sh), which runs on every change to the repo.

{{demo-snippet:root-of-trust}}
`,
      },
    ],
  },
  {
    id: 'permissions',
    title: 'Permissions and policy',
    aliases: ['accountable-autonomy'],
    description:
      'Say what each agent may do, pass part of that to another agent, and cap spending and call rates. One policy file drives every check.',
    articles: [
      {
        id: 'delegation-chains',
        title: 'Permission chains',
        summary:
          'Pass permission from a person to an agent to a helper agent, with every step signed and checked.',
        body: `
This guide helps you hand permission down a line: from a person or company, to an agent, to a helper agent. Use it when one agent needs to give another a smaller piece of what it's allowed to do.

## Why chains

Say a company lets an agent submit claims, and the agent passes one claim on to a worker. Later, someone asks: who allowed this action, and how much were they allowed at each step? A permission chain answers both. In this guide, "delegate" means to hand part of your permission to someone else, and the company at the top is called the principal.

See it in the browser: the [interactive demos](/demos/envelope/) show a chain whose limits block an action two steps down, and an action that can't be undone that you can veto while there's still time.

## Three rules

1. Each link is a signed Vouch Protocol credential. Its **issuer** is the **subject** of the link before it.
2. No link can be broader than the one before, on action, target, resource, time, rate or policy. You can't hand on permission you don't have.
3. The chain must start with someone you trust, usually a person or a system root. You tell the verifier who: these are the trusted roots.

## Try it first, with did:key (nothing hosted)

A did:key carries its own public key, so you can build and check a whole chain on machines that never talk to a server.

Each party runs \`vouch init\` once, on its own machine, and sends the others its DID (\`vouch whoami\` prints it).

First, the company grants the agent a narrow part of what it may do:

\`\`\`bash
vouch delegate --to <agent DID> --action submit_claim --target claim:HC-001 --resource orders --valid-for 8h --out grant.json
\`\`\`

Next, the agent passes a narrower part on to a worker. \`--parent\` is the grant the agent holds, and the file written is the grant chain for the worker:

\`\`\`bash
vouch delegate --to <worker DID> --action submit_claim --target claim:HC-001 --resource orders/HC-001 --parent grant.json --out chain.json
\`\`\`

Then the worker signs an action under that chain. A credential stays valid for five minutes unless you pass \`--valid-for\`:

\`\`\`bash
vouch sign --json '{"action":"submit_claim","target":"claim:HC-001","resource":"orders/HC-001"}' --parent chain.json > action.json
\`\`\`

Last, the verifier names the company, once, as a place a chain may start. Then it checks:

\`\`\`bash
vouch trust <company DID>
vouch verify action.json
\`\`\`

Without the \`vouch trust\` line, the check is refused, and the message says the chain's starting point isn't trusted.

A worker that tries to sign for something outside its grant (here, \`orders/HC-002\`) is refused while signing.

The same flow in one Python file, with three in-memory identities:


\`\`\`python
import vouch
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
print(ok, passport.issuer == worker.did)   # True True
\`\`\`

A verifier accepts a credential once, so checking the same credential a second time returns \`(False, None)\`. In a demo, pass \`replay_store=False\` to check it again.

The same flow in TypeScript (save it as a \`.mts\` file):

\`\`\`typescript
import { AgentIdentity, grantChain, verify } from '@vouch-protocol-official/sdk';

const company = await AgentIdentity.create(undefined, { persist: false });
const agent = await AgentIdentity.create(undefined, { persist: false });
const worker = await AgentIdentity.create(undefined, { persist: false });

const grant = await company.delegate({
  action: 'submit_claim', target: 'claim:HC-001', resource: 'orders', to: agent.did,
});
const subGrant = await agent.delegate({
  action: 'submit_claim', target: 'claim:HC-001', resource: 'orders/HC-001',
  to: worker.did, parentCredential: grant,
});
const action = await worker.sign({
  intent: { action: 'submit_claim', target: 'claim:HC-001', resource: 'orders/HC-001' },
  parentCredential: grantChain(grant, subGrant),
});
// The second (ML-DSA) key of everyone in the chain. A did:key name holds only the first.
const secondKeys = new Map(
  [company, agent, worker].map((a) => [a.did, a.signer.publicKeyMLDSAMultikey()]),
);
const result = await verify(action, undefined, {
  trustedRoot: [company.did],
  mldsaKeyResolver: (did) => secondKeys.get(did),
});
console.log(result.valid); // true
\`\`\`

The sections below cover the same ideas with did:web identities, which need a hosted DID Document.

## Build a chain in Python

Each credential hangs under its parent with \`parent_credential=\`.

- An action gets one link for each grant above it.
- A new grant names its parent by digest, a short fingerprint of the exact grant above it.
- Each grant names who receives it (\`delegatee\`).

The signer refuses a child that's broader than its grant:

\`\`\`python
from vouch import Signer, generate_identity

principal = Signer.from_keypair(generate_identity("principal.example.com"))
agent = Signer.from_keypair(generate_identity("agent.example.com"))
sub_agent = Signer.from_keypair(generate_identity("sub-agent.example.com"))

# Principal delegates authority to the agent.
principal_link = principal.sign(
  intent={"action": ["read"], "target": ["claim:HC-001"], "resource": "claims",
          "delegatee": "did:web:agent.example.com"},
  valid_seconds=3600,
)

# Agent narrows and re-delegates to the sub-agent.
agent_link = agent.sign(
  intent={"action": "read", "target": "claim:HC-001", "resource": "claims/HC-001",
          "delegatee": "did:web:sub-agent.example.com"},
  valid_seconds=300,
  parent_credential=principal_link,
)

# The sub-agent is handed the grant chain: a list of grants, root first.
from vouch import grant_chain
chain = grant_chain(principal_link, agent_link)

# Sub-agent signs its actual action under the chain.
action = sub_agent.sign(
  intent={"action": "read", "target": "claim:HC-001", "resource": "claims/HC-001"},
  valid_seconds=60,
  parent_credential=chain,
)
\`\`\`

New in 5.0.0: if your key is in a key file, load it with \`Signer(private_key=Path("agent.key.json"))\` (\`from pathlib import Path\`). The file names the DID. See [Load the key file into the signer](/help/#load-key-file), which also covers the other SDKs.

## Pass a grant on

When an agent hands part of its permission to another agent:

1. The new grant names its parent by digest.
2. The agent receiving it gets the grant chain: a list of grants, root first.

Each step adds one grant, and every grant is tied to its exact parent.

A sub-grant handed on alone is refused at signing with "this grant names a parent grant; pass the whole grant chain". Pass the chain instead.

Before it signs, the signer checks the signature of every grant above it. A grant that was changed is refused: "Delegation refused: the parent grant's signature does not verify". There is nothing to turn on. Signing never opens a connection, so a did:key grant is always checked, and a did:web grant is checked when the signer has its issuer's key (\`trust.keys\` in the policy, or \`key_resolver=\`). For any other grant, the signer says which signature it could not check, and whoever receives the call checks it.

To check what you were handed, run \`vouch verify grant.json\`, or \`vouch verify chain.json\` for a whole chain. A sub-grant alone only proves who signed it. The chain shows whether it comes from a root you trust.

Here the sub-agent from the chain above (the one holding \`chain\`) passes part of its grant to a helper. In Python, the agent holding a grant (or a chain) passes it on with one call. An \`AgentIdentity\` does the same with \`agent.delegate(..., parent_credential=chain)\`:

\`\`\`python
import vouch
from vouch import grant_chain

helper_did = "did:web:helper.example.com"
sub = vouch.delegate(action="read", target="claim:HC-001", resource="claims/HC-001/notes",
                     to=helper_did, signer=sub_agent, parent_credential=chain)
handoff = grant_chain(chain, sub)   # hand this list to the helper
\`\`\`

In TypeScript:

\`\`\`typescript
import { grantChain } from '@vouch-protocol-official/sdk';

const helperDid = 'did:web:helper.example.com';
const sub = await subAgent.delegate({ action: 'read', target: 'claim:HC-001',
  resource: 'claims/HC-001/notes', to: helperDid, parentCredential: chain });
const handoff = grantChain(chain, sub); // hand this array to the helper
\`\`\`

From the command line, \`--parent\` takes the grant or chain file you were handed, and \`--out\` writes the chain to hand on. The sub-agent runs the first line. The helper signs under the result with the second. The action is written out as JSON so it stays inside the grant:

\`\`\`bash
vouch delegate --to did:web:helper.example.com --action read --resource claims/HC-001/notes --parent chain.json --out sub-chain.json
vouch sign --json '{"action":"read","target":"claim:HC-001","resource":"claims/HC-001/notes"}' --parent sub-chain.json
\`\`\`

Chains built the older nested way still verify.

The shortest path takes two calls:

1. The principal issues the grant with \`vouch.delegate(..., to=agent_did)\`.
2. The agent's tools are wrapped with \`vouch.sign_tools([...], parent_credential=grant, action=..., target=..., resource="invoices/{invoice_id}")\`. The resource names what each call acts on, and it sits under the grant's resource.

Or keep the grant out of the code. Wrap the tools without \`parent_credential=\`, save the grant in a file, and name the file when you start the agent:

\`\`\`bash
VOUCH_GRANT=grant.json python3 agent.py
\`\`\`

Every call the agent signs is now signed under that grant, and a call the grant doesn't cover doesn't run. You can swap the file at any time: it's read again for each call. The \`vouch\` command, the MCP signer and the sidecar read it too. When the agent hands part of its permission on, it gets the whole chain back, ready to give to the helper.

Only the agent a grant names can sign under it, and only within the grant.

## What narrowing means

Each link must be the same as, or smaller than, the one above. Here's what that means for each part:

- **Action and target** are a string or a list of strings. The child's set must sit inside the parent's. \`"*"\` is an ordinary string, not a wildcard.
- **Resource:** the child's resource is the parent's, or goes further down at a \`/\`. So \`claims\` covers \`claims/HC-001\`. But \`claims/*\` is a literal name and covers nothing below it. A resource with a \`.\` or \`..\` segment, a backslash, \`%2F\` or \`%5C\` is refused.
- **Time:** the child's validity window sits inside the parent's.
- **Rate:** a child can't allow a burst the parent forbids. Under 10 an hour, 240 a day is refused (all 240 could land in one hour), and 2 every 12 minutes is allowed.
- **Number limits** narrow by name. A \`max\` limit (\`maxSpend\`, \`max_calls\`) can only go down, and a \`min\` limit (\`minScore\`, \`min_age\`) can only go up. Any other number, such as \`minutesPerDay\`, stays the same. If the policy names a \`currency\`, every amount under it must name the same one. \`policy.maxSpend\` caps the \`amount\` of every action under the grant. \`vouch delegate --max-spend 100\` sets it.
- **Left out:** a part a link leaves out comes from its parent. A part written as \`null\` is refused.

## "* means nothing special in a grant" {#grant-star}

The full message starts "* means nothing special in a grant: wildcards belong in policy rules". You asked \`delegate\` for a resource with a \`*\` in it, and no grant was made.

In a policy rule, \`reports/*\` is a pattern. In a grant, \`*\` is only a character, so a grant for \`reports/*\` would not cover \`reports/q3\`.

You don't need the star. A grant already covers everything under its resource:

\`\`\`bash
# Refused
vouch delegate --to did:web:helper.example.com --action read --resource "reports/**"

# Covers reports/q3 and everything else under reports
vouch delegate --to did:web:helper.example.com --action read --resource reports
\`\`\`

To allow less, name the exact resource, such as \`reports/q3\`. If you want a pattern, write it in a policy rule. A resource that is a tool's arguments (a JSON object) keeps a \`*\` in its values as it is.

## Verify

Tell the verifier where the chain may start. A bare domain means its did:web. A did:webvh root is always the exact DID:

\`\`\`python
import vouch

ok, passport = vouch.verify(action, trusted_root=["principal.example.com"])
\`\`\`

Or, at the command line, save it once with \`vouch trust principal.example.com\`. After that, \`vouch verify credential.json\` uses it. The command writes \`trust.roots\` in the policy in use and prints its path: the file \`VOUCH_POLICY\` names, then \`./vouch-policy.json\`, then your own \`~/.vouch/policy.json\`.

In code, name the roots yourself with \`trusted_root=\` (TypeScript \`trustedRoot\`, Go \`WithTrustedRoot\`). It takes one DID, a list of DIDs, or a map from DID to key. An empty list trusts nobody. Or load a policy file whose \`trust.roots\` lists them, and pass \`policy=\`.

A chained credential with no trusted roots is refused. The message names the chain's root, and the help says what to do next. If you are the caller, get a chain that starts with someone the server trusts. Only the server's owner decides, on purpose, to add a root.

Each link carries the signed grant it came from. The verifier checks that:

- every grant's signature is good
- each grant sits under the grant before it (if not, it's refused with \`delegation_parent_mismatch\`)
- each grant names the next agent in line
- each grant is still current
- the chain starts at a trusted root
- no step is broader than the one before

When one of these checks fails, the answer also has a fixed \`code\`, such as \`scope_exceeds_parent\`. It is spelled the same in every language, so your program can match on it. See [the list of codes](/help/#refusal-codes).

There's no fixed limit on length, but a chain bigger than 1 MiB is refused before any signature is checked.

The keys of the grant issuers come from one of: did:key, their did:web DID documents, the latest state of their did:webvh logs, a \`trusted_root\` map, or \`key_resolver=\`. To check a did:web chain with nothing hosted, give the verifier the key of every DID in the chain, the signer included:

\`\`\`python
import vouch
from vouch import AgentIdentity

# Three did:web identities, checked here with nothing hosted.
company = AgentIdentity("company.example", persist=False)
agent = AgentIdentity("agent.example", persist=False)
worker = AgentIdentity("worker.example", persist=False)

grant = company.delegate(
    action="submit_claim", target="claim:HC-001", resource="orders", to=agent.did,
)
sub_grant = agent.delegate(
    action="submit_claim", target="claim:HC-001", resource="orders/HC-001",
    to=worker.did, parent_credential=grant,
)
action = worker.sign(
    action="submit_claim", target="claim:HC-001", resource="orders/HC-001",
    parent_credential=vouch.grant_chain(grant, sub_grant),
)

# The key of every DID in the chain, the signer (worker) included.
keys = {
    company.did: company.public_key_jwk,
    agent.did: agent.public_key_jwk,
    worker.did: worker.public_key_jwk,
}
# The ML-DSA key of every DID too, because each step carries both proofs.
mldsa = {a.did: a.signer.public_key_mldsa() for a in (company, agent, worker)}
ok, passport = vouch.verify(
    action,
    trusted_root=[company.did],   # where the chain may start
    key_resolver=keys.get,         # did -> Ed25519 key
    mldsa_key_resolver=mldsa.get,  # did -> ML-DSA key
)
print(ok)   # True
\`\`\`

Passing the map as \`trusted_root=keys\` works too, if it lists every DID in the chain, the signer included. But then every DID in the map is also a trusted starting point. So the \`key_resolver\` form above, with \`trusted_root\` naming only the root, is the tighter choice.

## End every grant at once (grant epochs) {#grant-epochs}

A grant can carry a number, \`intent.delegateeEpoch\`. It is the number the agent holds when the grant is made. Raise the agent's number, publish it to your guards, and every grant with the old number stops working.

\`\`\`python
from vouch.guard import Guard
from vouch.status.authority import AuthorityEpochs, sign_authority_state

# Pin both keys of the authority: Ed25519 and ML-DSA.
epochs = AuthorityEpochs({authority.did: {
    "ed25519": authority.get_public_key_multikey(),
    "mldsa": authority.public_key_mldsa_multikey(),
}})
epochs.publish(sign_authority_state(authority, 0, subject_did=worker.did))
guard = Guard(policy, authority_source=epochs)

# Put the worker's number into each grant you give it:
# intent={..., "delegatee": worker.did, "delegateeEpoch": 0}

# To end every grant the worker holds, publish the next number to every guard:
epochs.publish(sign_authority_state(authority, 1, subject_did=worker.did))
\`\`\`

- Python, TypeScript (\`GuardOptions.epochs\`) and Go (\`WithGuardEpochs\`) check this.
- Publish to every guard first. Give grants with the new number only after that.
- A guard that has not heard the new number refuses the new grants, and still accepts the old ones until they end.
- Once a guard checks numbers, it also refuses a grant with no number, and an agent whose number it has not heard. So publish the first number, and put it in every grant, before you turn this on.

## What a credential and a chain must hold {#what-a-credential-must-hold}

A verifier refuses a credential that leaves out any of these: the Vouch Protocol context in \`@context\`, a DID in \`credentialSubject.id\`, \`intent.action\`, \`intent.target\` and \`proof.created\`. Every call Vouch Protocol signs has them.

- \`intent.action\` and \`intent.target\` are text, or a list of texts, and never empty. A \`delegatee\`, when there is one, is a DID.
- Only a grant may leave the target out, and only where it is checked as a grant.
- Every link in a chain holds \`parentProofValue\`, \`validFrom\`, \`validUntil\`, an \`intent\` with its \`resource\`, and the whole signed grant. Anything less is \`malformed_delegation\`.
- Nobody may be in a chain twice. That is refused as \`delegation_cycle\`.

If something that used to work is refused after an upgrade, sign it again with a current version.

## What a grant cannot name

\`vouch delegate\` refuses \`*\` as an action or a resource, because a grant names what it covers. It refuses \`reports/**\` too, and prints what to type instead. \`--resource reports\` covers everything under \`reports\`.

## Try it yourself {#try-delegation}

The [delegation chain demo](/demos/delegation/) shows this step by step in your browser. To do the same on your own machine, install with \`pip install vouch-protocol\`, then run these commands in a terminal. It's [examples/demos/delegation.sh](https://github.com/vouch-protocol/vouch/blob/main/examples/demos/delegation.sh), which runs on every change to the repo.

{{demo-snippet:delegation}}
`,
      },
      {
        id: 'job-card-limits',
        title: 'Write a job card',
        summary:
          'Write the limits for a whole job yourself, or check a draft made from your prompt.',
        body: `

This guide helps you give an agent one job card for a whole job. Use it when one prompt starts a lot of work, and you want to say up front what the agent and its helpers may do.

## Vouch Protocol checks actions, not thoughts

A job card lists what the agent may do: free, only so many times, or only after asking you. Every call that goes through a guard is checked against it before it runs, and a call past it is refused. A tool the agent calls as a plain function, with no guard, is not checked. Vouch Protocol cannot see why the agent does something. A mistake your limits allow still gets through, such as reading April's sales when you meant March. So write the card as narrow as the job.

## Write the limits yourself (the main way)

Put them in a small YAML file:

\`\`\`yaml
job: Find out why sales dropped in March
free:
  - read_sales
limited:
  - send_email: { max: 1, to: asha@acme.com }
ask_first:
  - deploy
\`\`\`

Then run the agent under it:

\`\`\`bash
vouch job --limits card.yaml -- python agent.py
\`\`\`

The card lasts one hour unless you add a line such as \`ends_in: 2h\`. You see the card in plain words, and it is signed with your key only when you say Yes. In code, pass the same text: \`owner.job_card("Find out why sales dropped in March", to=agent.did, target="acme", limits=text)\`.

## Or check a draft made from your prompt (optional)

Give a prompt and your agent's tools, and you get a draft card to check:

\`\`\`bash
vouch job "Find out why sales dropped in March" --tools tools.json -- python agent.py
\`\`\`

The draft comes from word rules, with no model, and it does not understand your prompt. It starts from your own rules and only narrows them:

- **A tool the prompt does not clearly name asks you first.** It is never free. For the prompt above, only \`read_sales\` is free.
- **Pay, health, personal and secret data is never free** unless your rules say so. A tool counts as one by its name and its description, so \`read_salaries\` is pay data.
- **Broad tools always ask first.** For \`run_sql\` or a shell, the draft names a narrower tool, or says to give it a read-only login.
- **Your rules are the ceiling.** Each tool's \`group\` is the loosest the draft may go. Pass your guard's policy too (\`policy=\`), and a tool it doesn't allow is left off, a critical tier asks first, and a sensitive tier is at most limited.
- **A vague prompt gets a question.** For "Make our app better", every tool asks first, and you see one short question: what exactly should the agent do?

Press **Change** to edit the draft before you sign. Read every line first. A draft is a draft.

## Use the card with your agent framework

From 5.1.0, your framework's tools work under the card. Make a helper, and pass it as the signer:

\`\`\`python
from vouch import sign_tools

helper = lead.helper(actions=["look_up_customer"], parent_credential=card)
tools = sign_tools([look_up_customer], signer=helper, guard=guard)
\`\`\`

- Every call is signed under the card the helper holds. You pass no grant.
- \`guard\` checks and counts each call before the tool runs. If it says no, the tool does not run.
- Leave \`guard\` out when the tool's server has a guard of its own. That guard counts the call.
- Several helpers can share the same tools. Call \`sign_tools\` once for each helper, and give each one its own list.
- When a tool fails after the guard counted the call, the call still counts, and the error says so.

It is the same in LangChain, LangGraph, CrewAI, AutoGen, OpenAI, Google ADK, Pydantic AI, Microsoft Agent Framework, Strands, LlamaIndex and the Claude Agent SDK. In TypeScript, use \`signTools\`, \`signAiSdkTools\` or \`signMastraTools\` (SDK 6.1.0).
`,
      },
      {
        id: 'replica-identities',
        title: 'Copies of an agent',
        summary:
          'Give each running copy of an agent its own identity, with permission it cannot pass on.',
        body: `

This guide helps you run several copies of one agent. Use it when the same agent runs on more than one machine or process at the same time.

## Why each copy gets its own identity

Say you run three copies of one agent. If they all use one DID, you cannot tell them apart in your logs. And each identity can hold only one live heartbeat session. Two sessions from one key look exactly like a stolen key.

So each copy gets a DID of its own. Your agent signs each copy a **replica grant**: a permission slip that says "this copy may do this, for me".

- The copy can never do more than the grant says.
- Outside a job card, the copy cannot hand its permission on to anyone else.
- Under a job card, the copy may make helpers with no more than it holds, and they count against the same card. It can never make another copy.
- You can cut off one copy, and the others keep working.

A replica grant lasts one day unless you choose another length.

Read [Copies of an agent](/concepts/replicas/) for the picture, or try the [One agent, many copies demo](/demos/replicas/).

## In Python

(new in 5.0.0: \`AgentIdentity\` and \`trusted_root=\`; on 4.4.1 use \`Agent\` and \`trusted_roots=\`)

\`\`\`python
import json

import vouch
from vouch import AgentIdentity, Guard, Call
from vouch.delegation.replica import issue_replica_identity

agent = AgentIdentity(persist=False)

# One copy, with its own DID. It may read orders, and nothing more.
copy, grant = issue_replica_identity(
    agent.signer, action="read", target="shop", resource="https://shop.example.com/orders"
)
second, second_grant = issue_replica_identity(
    agent.signer, action="read", target="shop", resource="https://shop.example.com/orders"
)

def call(signer, its_grant, action="read", resource="https://shop.example.com/orders/17"):
    return signer.sign(
        intent={"action": action, "target": "shop", "resource": resource},
        parent_credential=its_grant,
    )

# A did:key names only the Ed25519 key, so give the verifier each ML-DSA key.
signers = (agent.signer, copy.signer, second.signer)
mldsa = {s.did: s.public_key_mldsa() for s in signers}
ok, passport = vouch.verify(call(copy, grant), trusted_root=[agent.did], mldsa_key_resolver=mldsa.get)
print(ok, passport.issuer == copy.did)

# More than the grant: the signer says no.
try:
    call(copy, grant, action="delete")
except Exception as error:
    print(error)

# A copy cannot hand its permission on.
try:
    copy.sign(
        intent={"action": "read", "target": "shop",
                "resource": "https://shop.example.com/orders",
                "delegatee": second.did},
        parent_credential=grant,
    )
except Exception as error:
    print(error)

# Cut off one copy. The other keeps working.
policy = {
    "version": 1,
    "target": "shop",
    "trust": {
        "roots": [agent.did],
        "keys": {
            s.did: {"ed25519": s.get_public_key_multikey(), "mldsa": s.public_key_mldsa_multikey()}
            for s in signers
        },
    },
    "rules": [{"did": "*", "allow": [{"action": "read", "resource": "https://shop.example.com/orders/**"}]}],
}
with open("vouch-policy.json", "w") as f:
    json.dump(policy, f)
guard = Guard("vouch-policy.json")
guard.revoke(copy.did)
for signer, its_grant in ((copy, grant), (second, second_grant)):
    decision = guard.check(
        call(signer, its_grant),
        Call(action="read", resource="https://shop.example.com/orders/17"),
    )
    print(decision.allowed, decision.reason)
\`\`\`

It prints:

\`\`\`text
True True
Delegation violates the non-expansion rule: the child is broader than the parent grant on 'action'. This asks for more than the grant you sign under allows, on 'action'. Ask for no more than the grant allows, or ask whoever gave you the grant for a wider one
Delegation refused: grant 1 of the grant chain is a replica grant, and a replica cannot hand its authority on (replica_chain_too_long)
False credential revoked
True None
\`\`\`

The copy signs with its grant as \`parent_credential\`. A verifier that trusts your agent then accepts the copy's calls, within the grant.

## In TypeScript

\`\`\`typescript
import { AgentIdentity, issueReplicaIdentity, verify } from '@vouch-protocol-official/sdk';

const agent = await AgentIdentity.create(undefined, { persist: false });
const { replica, grant } = await issueReplicaIdentity(agent, {
  action: 'read', target: 'shop', resource: 'https://shop.example.com/orders',
});

const call = await replica.sign({
  intent: { action: 'read', target: 'shop', resource: 'https://shop.example.com/orders/17' },
  parentCredential: grant,
});
// The second (ML-DSA) key of the agent and the copy. A did:key name holds only the first.
const secondKeys = new Map([agent, replica].map((a) => [a.did, a.signer.publicKeyMLDSAMultikey()]));
const result = await verify(call, undefined, {
  trustedRoot: [agent.did],
  mldsaKeyResolver: (did) => secondKeys.get(did),
});
console.log(result.valid); // true
\`\`\`

(\`trustedRoot\` is new in 6.0.0; on 5.4.1 use \`trustedRoots\`)

## In other languages

| Language | Call |
|---|---|
| Go | \`agent.IssueReplica(action, target, resource, signer.ReplicaOptions{})\` |
| Rust | \`agent.issue_replica(action, target, resource, ReplicaOptions::default())\` |
| C++ | \`agent.issue_replica(action, target, resource)\` |
| .NET | \`agent.IssueReplica(action, target, resource)\` |
| Java | \`agent.issueReplica(action, target, resource)\` |
| Swift | \`agent.issueReplica(action:target:resource:)\` |

Each gives back the copy's identity and its grant.

## Cut off one copy

Revoke that copy's DID, or its grant. At a server that is \`vouch revoke <copy DID>\`, or \`guard.revoke(copy.did)\` in code.

You can also give the grant a status list entry when you issue it (\`credential_status=\` in Python). Then you revoke it on your status list, and every verifier that reads the list hears about it.

## Why a copy cannot pass it on

Outside a job card, a signer refuses to sign a new grant under a replica grant. Every verifier refuses such a chain too, with the reason \`replica_chain_too_long\`. To give permission to another agent, issue the grant from your original agent.

Under a job card, a copy may make helpers, as the lead does, because the card already caps the whole family: every helper counts against the same limits and stops with the same stop. So \`copy.helper(actions=["look_up_customer"])\` works. (See [helper calls and post-quantum signatures](#hybrid-pq).) A copy of a copy is still refused, so the number of copies stays the number the original agent made. A guard that refuses such a chain says "a copy of an agent cannot hand this on: ask the agent it was copied from".

\`issue_replica_identity\` gives back the copy as an \`AgentIdentity\` that remembers its grant, so \`copy.sign(...)\` and \`copy.sign_call(...)\` need no \`parent_credential\`.

## Try it yourself {#try-replicas}

The [one agent, many copies demo](/demos/replicas/) shows this step by step in your browser. To do the same on your own machine, install with \`pip install vouch-protocol\`, save this as a file, and run it with Python. It's [examples/demos/replicas.py](https://github.com/vouch-protocol/vouch/blob/main/examples/demos/replicas.py), which runs on every change to the repo.

{{demo-snippet:replicas}}
`,
      },
      {
        id: 'watch-a-swarm',
        title: 'Watch a swarm grow',
        summary:
          'See your agent, its helpers and its copies live, and what each one has used.',
        body: `
A job card is one signed permission you give an agent for a job. The agent can make helpers and copies of itself, and they all share the card's limits. This guide shows the whole family live. New in 5.0.0.

## Try the demo {#watch-demo}

From a copy of the repo, this one command starts a vitals service on your computer (the service that counts every call in one place), prints a link to the live page, and grows a swarm while you watch. Press Enter at the end to stop the whole job.

\`\`\`bash
pip install "vouch-protocol[vitals]" && python examples/swarm_family_live.py
\`\`\`

## Watch your own job {#watch-own-job}

1. Find your DID (your identity's name) with \`vouch whoami\`.

2. Save this as \`vitals-policy.json\`. It is the smallest set of settings the vitals service starts with.

\`\`\`json
{"version": 1, "heartbeat": {"vitalsService": {}}}
\`\`\`

3. Start the vitals service, and leave it running. Put your DID in place of \`YOUR_DID\`.

\`\`\`bash
vouch vitals --counter --trusted-authority YOUR_DID --policy vitals-policy.json
\`\`\`

It prints one line. \`vitals\` is the service's DID, and \`counter\` is the id of its count.

4. Make \`card.json\`, a job card counted at that service. Put the two values from step 3 in place of \`VITALS_DID\` and \`COUNTER_ID\`, and your agent's DID in place of \`AGENT_DID\`. It shows you the card and asks before it signs.

\`\`\`python
import json
from vouch import AgentIdentity
from vouch.job import job_card
from vouch.job.vitals import VitalsJobStore

store = VitalsJobStore("http://127.0.0.1:8088", vitals="VITALS_DID", store_id="COUNTER_ID")
card = job_card(AgentIdentity.load(), "Read the files and run the tests", to="AGENT_DID",
                tools=["read_file", "run_tests"], target="acme-dev", store=store)
with open("card.json", "w") as f:
    json.dump(card, f)
\`\`\`

5. Watch it, in a second terminal. Put the vitals DID from step 3 in place of \`VITALS_DID\`.

\`\`\`bash
vouch job watch card.json --vitals http://127.0.0.1:8088 --vitals-did VITALS_DID
\`\`\`

6. Open the link it prints, in a browser on the same computer. The link works once, within 2 minutes, and only for the first browser that opens it. Run the command again for a new one.

## Can I trust what it shows? {#watch-trust}

Every answer and every change comes signed by the vitals service, for your read only. The command checks each one against the vitals DID you gave it. If another program answers at that address, or anything was changed on the way, it prints **NOT confirmed** in red and shows nothing from it. The page checks each change too, and shows NOT confirmed instead of the family.

The terminal also tells you when the page link is used. If anyone tries it again, it is refused and the terminal says so. If the terminal says the page was opened but your browser shows nothing, someone else on that computer opened it first. Run the command again for a new link.

## What you see {#watch-what-you-see}

- A tree of who made whom, starting from your agent. Each one appears at its first call under the card.
- What each one may do, and what it has used on each line that has a limit.
- Its refusals.
- Whether it is running, quiet (no call for 60 seconds), paused or stopped.
- A note when the family grows fast, such as 40 helpers in 10 seconds. It is there to tell you.

The terminal redraws the tree as things change. If you send the output to a file, it prints one line for each change. Add \`--once\` to print the family one time and stop.

## Stop the job {#watch-stop}

The page and the command only read. To stop the job for every agent in the family:

\`\`\`bash
vouch revoke card.json --vitals http://127.0.0.1:8088 --vitals-did VITALS_DID
\`\`\`

To pause one agent, and every helper it made, while the rest of the family works on, put its DID in place of \`AGENT_DID\`:

\`\`\`bash
vouch job pause AGENT_DID --vitals http://127.0.0.1:8088 --card card.json --vitals-did VITALS_DID
\`\`\`

The view shows it, and every helper below it, as paused. An agent the vitals service pauses by its own rule shows as paused, with any helper it made after the pause. The helpers it made before keep working. The command prints a pause id. \`vouch job resume AGENT_DID PAUSE_ID\` with the same options lets it go on.

To say yes to a request that is waiting for you, where \`1\` is its number:

\`\`\`bash
vouch job approve 1 --vitals http://127.0.0.1:8088 --card card.json --vitals-did VITALS_DID
\`\`\`

## What it does not cover {#watch-not-covered}

Vouch Protocol checks each call that reaches a guard against the limits you set. It does not check these:

- **Bad work inside the limits.** If the card allows an email to Asha, a badly written email to Asha is allowed too.
- **Any route without a guard.** A tool, a file or a network path with no guard in front of it is not checked at all.
- **Harm built from small allowed steps.** Each call is checked on its own, so steps that are each allowed can still add up to something you did not want.
- **Whatever happened before the stop.** A stop refuses every call from then on. It does not undo calls that already ran.
- **An agent on the same computer when the fence is off.** Without the fence, an agent running as you can reach the counter's files and your key, and so do what you can. Turn the fence on, or keep the counter and your key on another computer.
`,
      },
      {
        id: 'job-cards',
        title: 'Job cards for swarms of agents',
        summary:
          'Approve the job once. Your agent and every helper it makes share one set of limits.',
        body: `
This guide helps you give an agent one job and keep it, and every helper it makes, inside that job. Use it when an agent works on its own for a while and may start helpers.

Approve the job once. Every helper stays inside it. You write one job card, or check a draft made from your prompt, and read it in ten seconds: what the agent is free to do, what it may do only so many times, and what it must ask you about first. Job cards are new in release 5.0.0.

The [job card demo](/demos/job-card/) runs the whole story in your browser. For the ideas, see [Swarms of agents](/concepts/swarms/).

**Long sessions.** Heartbeats keep trust live while the agent works. The job card keeps it inside the job. An agent that works all night stays trusted all night, and you can stop it in the middle. See [Long sessions](/concepts/long-sessions/).

## The three groups

- **Free to do:** allowed, and not counted. For example, run the tests.
- **Limited:** allowed up to a number, for the whole family of agents. For example, 20 different customers, or 1 email, only to asha@acme.com.
- **Ask me first:** each call waits for your yes. For example, deploy, delete or pay.

A guard refuses anything that is not on the card.

A call that leaves out an argument a line rules on is refused too. The tool would run with its own default for it, which nobody checked. A call with two arguments whose names differ only in letter case is refused as well.

## Start a job from your terminal

Write down the tools your agent has, and the people the job may name:

\`\`\`bash
echo '[{"name":"crm_lookup","arguments":["customer_id"]},{"name":"send_email","arguments":["to","body"]},{"name":"deploy","arguments":["env"]}]' > tools.json
echo '[{"name":"Asha","values":{"email":"asha@acme.com"}}]' > contacts.json
\`\`\`

Then start the job. Everything after \`--\` is the command that runs your agent:

\`\`\`bash
vouch job "Look up 20 customers and email Asha when done" --tools tools.json --contacts contacts.json --target acme-dev -- python agent.py
\`\`\`

\`vouch job\` drafts a card from your prompt and the tools, for you to check. No AI model is used, so the same prompt gives the same draft every time. To write the limits yourself instead, see [Write a job card](/help/#job-card-limits). It shows you the card, and waits:

\`\`\`text
JOB CARD    ends in 1 hour
"Look up 20 customers and email Asha when done"

For:        this agent (did:key:z6Mk...ktH)
Shared by:  this agent and every helper it creates

LIMITED
  crm lookup           crm_lookup       20 different customers
  send email           send_email       1, only to asha@acme.com

ASK ME FIRST
  deploy               deploy

Everything else is refused.
Counted at: this computer
Fence: on (Linux)
Note: test code the agent writes runs as you. Vouch Protocol checks tool calls, not that code.
\`\`\`

Say Yes, Change or No. Change opens the card's text in your editor. Only a yes signs the card, with your key. Then \`vouch job\` makes a fresh identity for the agent and starts your command with it and the card, in \`VOUCH_KEY\`, \`VOUCH_DID\` and \`VOUCH_GRANT\`.

\`sign_tools\` signs each call under the card by itself, so the agent passes no grant.

The card holds only for calls that reach a guard: a tool wrapped with \`sign_tools(tools, guard=guard)\`, or a tool on a server with a guard (see The tool side below). A tool the agent calls as a plain function, with no guard, is not checked or counted. When the agent stops, \`vouch job\` says what the guards checked, or that no call reached one.

## Your key is never the agent's key

You and the agent are two programs, so the agent can never sign as you.

- **On Linux** (with Landlock), the agent runs inside a fence that can't reach your key or the counts. A Python agent's own Python and virtual environment are opened for it to read and run, with no flag: their bin, lib and include folders, and only for a real Python install. They are never opened for writing. A virtual environment in the workspace is the agent's to change, so nothing more is opened for it: add a folder it needs outside with \`--rx\`.
- **On other systems**, your key needs a passphrase, and you type it each time \`vouch job\` signs. A key saved without one is refused. So is a key whose lock is kept in your computer's own vault, which is what \`vouch init\` does by default: the agent runs as you, so it could open the vault too.

To make a key locked with a passphrase, run this in a terminal and choose a passphrase when asked:

\`\`\`bash
VOUCH_VAULT=none VOUCH_DIR=$HOME/.vouch-owner vouch init
\`\`\`

Then put the same \`VOUCH_DIR=$HOME/.vouch-owner\` in front of \`vouch job\`. Or pass \`--unlocked-owner-key\`, and the card then says so in plain words.

## The tool side

Each tool sits behind a guard that trusts you and takes calls under a job card:

\`\`\`python
from vouch import Guard
from vouch.guard import require
from vouch.policy import Rules

rules = Rules(target="acme-dev", roots=[owner.did])  # owner.did is your DID
for action in ("crm_lookup", "send_email", "deploy"):
    rules = rules.allow(action, resource="job:*/*")
guard = Guard(rules.trust_key(owner))  # a did:key owner: pin both its keys


@require(guard, action="crm_lookup")
def crm_lookup(customer_id: str) -> str:
    ...
\`\`\`

The guard's own rules still come first. The card can only narrow what they allow. The guard then counts each call at the job's counter on this computer, one folder under \`~/.vouch/jobs/\` that every guard on the computer shares. A call refused for any other reason uses no slot.

To count in one process instead, pass \`job_store=MemoryJobStore()\`. A store in memory forgets everything when its process ends: the counts, the stops and the yeses. A yes you signed before a restart is no yes after it, so the agent asks again. Apply your stop files again when the process starts. The folder store keeps all of this across restarts.

## Helpers

A helper is two lines the agent already has: a fresh identity, and a grant with fewer actions.

\`\`\`python
helper = AgentIdentity(persist=False)
grant = agent.delegate(to=helper, action=["crm_lookup"], parent_credential=[card])
\`\`\`

The helper signs with its own key, so you can see which one did what. Its grant comes from the card, so it shares the card's limits. Twenty helpers get 20 customer look-ups between them, never 20 each. There is no cap on how many helpers an agent makes.

## When a limit is reached

That one line stops, and the agent is told what to do next:

\`\`\`text
Stopped: 20 of 20 customers used. Ask the owner for more. Request 1 is waiting for the owner.
\`\`\`

Everything else carries on. Looking up a customer the family already looked up takes no new slot.

## Say yes to one thing

See the job, its counts and the requests waiting for you:

\`\`\`bash
vouch job
\`\`\`

Say yes to one request:

\`\`\`bash
vouch job approve 3
\`\`\`

It shows you the exact call first, and always asks. Your yes covers that one call, by the agent that asked, and lasts at most 15 minutes. The counter checks it again when it is used, so a yes that ran out is no yes.

## Stop the job

Use the job's id, which \`vouch job\` prints (\`st_...\`), or its card file, \`~/.vouch/jobs/<job>/card.json\`:

\`\`\`bash
vouch revoke st_...
\`\`\`

Every call under the card is refused from then on, free ones too. Where a server policy is present, the card's grant also goes on that server's revoked list. Work done before the stop stays done.

## Devices that count on their own

A card can give a robot, a board or a laptop with no network its own share of a limit. For example, 20 customer look-ups split 7, 7 and 6: each device counts its part, and the total never goes past 20. Choose Change, and write the devices and their shares in the card's text, by name. The card's screen then says it plainly: "Drone A may use 4 of the 10 customers, Drone B 6".

When a device needs your yes, the request and your signed yes travel as files. On the device:

\`\`\`bash
vouch job --export 7
\`\`\`

On your computer, with no connection needed:

\`\`\`bash
vouch job approve --file <request file>
\`\`\`

Back on the device:

\`\`\`bash
vouch job --import <yes file>
\`\`\`

The yes works only on that device, and lasts until the card ends.

\`vouch revoke <card file>\` also writes a signed stop file for these devices. Run \`vouch revoke <stop file>\` on a device, and it stops the one card the file names, and no other card. The device checks your signature on the stop first, so a stop file from anyone else stops nothing.

## If you run a service

When the person taps Yes on your own page, sign the card in your code. In Python:

\`\`\`python
card = owner.job_card(
    "Look up 20 customers and email Asha",
    to=agent, tools=[crm_lookup, send_email], target="acme-dev",
    approve=lambda screen, body: show_and_ask(screen),
)
\`\`\`

In TypeScript, \`AgentIdentity.jobCard\` does the same, with a \`MemoryJobStore\`. Only \`approve\` returning true signs the card. With no terminal and no \`approve\`, nothing is signed, and the message says to run \`vouch job\`.

## Which languages

Job cards work in all eight languages. Owners sign cards with the \`vouch job\` command, or in code with \`job_card\` in Python and C++, \`jobCard\` in TypeScript, Java and Swift, \`JobCard\` in Go and .NET, and \`job::issue\` in Rust. Every guard, in every language, checks and counts calls under a card. The rules themselves live in the Rust core, so every language reads a card the same way.

## What this does not cover

- Bad or unwise work inside the limits. Tests and people must catch it.
- Anything that skips a guard, such as a password the agent found.
- Files on the agent's own computer, unless its folder is fenced off.
- Harm built from small allowed steps. Limits make it smaller. They do not stop it.
- Whatever happened before the stop.
- A checker or guard you trusted by mistake.
- Code the agent writes and runs, such as tests. It runs as you.
- One signed call shown at two devices that count on their own runs at both. Each device counts it in its own share, so the card's limit still holds.
- An agent running unfenced as you can, in the end, do what you can. That includes changing the counts on your computer. Use the fence, or keep your key on another device.
`,
      },
      {
        id: 'grant-checks',
        title: 'Check grants',
        summary:
          'Look at a grant before you use it, and end grants all at once.',
        body: `
This guide helps you read and check a permission someone gave you. Use it before you sign under it.

## Read a grant {#read-grant}

\`\`\`bash
vouch verify grant.json
\`\`\`

It reads a grant, or a chain of grants, and says in words who lets whom do what, until when, and whether you trust who gave it. When you do not, it shows the command to run. \`vouch verify --policy vouch-policy.json\` gives the same answer a server with that policy gives.

## Check the signatures without signing {#check-grants}

\`\`\`python
from vouch.delegation.grants import check_parent_grants

check = check_parent_grants(grant)        # one grant, or a chain with the root first
print(check["refusal"], check["unchecked"])
\`\`\`

\`\`\`typescript
import { checkParentGrants } from '@vouch-protocol-official/sdk';

const { refusal, unchecked } = await checkParentGrants(grant);
\`\`\`

Nothing is fetched. A \`did:key\` grant is always checked. For other issuers, pass their key or DID document (\`key_resolver\` and \`documents\` in Python, \`GrantKeys\` in Go). The names: Go \`signer.CheckParentGrants\`, Rust \`check_parent_grants_json\`, C++ \`check_parent_grants\`, .NET \`Vouch.CheckParentGrants\`, Java and Swift \`Vouch.checkParentGrants\`. In Rust, C++, .NET, Java and Swift you pass a JSON request with \`parentCredential\` and \`now\`.

## End every grant at once {#grant-epoch}

A grant can record a number for the agent it is given to, as \`intent.delegateeEpoch\`. Raise the number and every grant with the old one stops working.

\`\`\`python
from vouch.guard import Guard
from vouch.status.authority import AuthorityEpochs

# Pin both keys of the authority: Ed25519 and ML-DSA.
epochs = AuthorityEpochs({authority_did: {"ed25519": authority_key, "mldsa": authority_mldsa_key}})
guard = Guard(rules, epochs=epochs)
epochs.publish(signed_state)   # the authority's newest state
\`\`\`

\`\`\`typescript
import { AuthorityEpochs, Guard } from '@vouch-protocol-official/sdk';

// Both keys of the authority here too.
const epochs = new AuthorityEpochs({ [authorityDid]: { ed25519: authorityKey, mldsa: authorityMldsaKey } });
const guard = new Guard(rules, { epochs });
\`\`\`

Go has \`WithGuardEpochs\`. Publish the new number to every guard first, and only then give grants with it.
`,
      },
      {
        id: 'policy-file',
        title: 'The policy file',
        summary:
          'Write vouch-policy.json once, and every Vouch Protocol service reads it.',
        body: `
This guide helps you write and check \`vouch-policy.json\`, the one file that sets your rules. Use it when you set up any Vouch Protocol service, or when you want to change who may do what.

## What it is

One file says who may call, what each caller may do, how old a credential may be, and the network settings. Every guard reads the same file, and so do the MCP signer, the vitals service, the sidecar and the media server. Write it once, check it, and point each service at it.

\`\`\`bash
vouch policy init --root yourcompany.com
vouch policy check
\`\`\`

- \`vouch policy init --root yourcompany.com\` writes a policy for grants from your company. Any agent holding a grant from that root may call, and may do what its grant allows. A did:web agent needs nothing more. For a did:key agent, see [Pin a did:key's second key](#two-keys).
- \`--action read_file\` and \`--resource reports\` narrow it. A web service also needs \`--target api.example.com\`, the name callers sign for. An MCP server uses its own name.
- \`--except reports/private\` keeps one part of \`--resource\` closed. Give it more than once to keep more parts closed. See [Keep part of it out](/help/#policy-except). (\`except\` and \`--except\` are new in 5.0.0; not in 4.4.1)
- It writes \`vouch-policy.json\` unless you name another file. It won't overwrite one unless you pass \`--force\`.
- \`vouch policy init --signer --action send_email\` writes one for a signer: what this machine's own identity may sign. Run it again with another action to allow more.
- \`vouch policy check [FILE]\` loads the file and lists every problem with where it is. \`--show\` also prints the policy as it was read.

## Pin a did:key's second key {#two-keys}

A signed call carries two signatures by default. A did:web agent's web document lists both public keys. A did:key name holds only one of them. So the server needs the other one before it can accept the call.

On the agent's machine, print the second key:

\`\`\`bash
vouch whoami --mldsa-key
\`\`\`

On the server, pin it in the policy file. Use the agent's DID and the key it printed:

\`\`\`bash
vouch trust --mldsa-key DID=KEY
\`\`\`

Do this for each did:key agent that calls. Do it for a did:key owner who gives grants too.

### Pin only the company (new in 5.1.0)

A grant can name the keys of the agent it is for. Your server then needs the company's keys and no others. Say Acme has fifty agents. Your server is told Acme's two keys, once, and it checks both signatures of all fifty, and of the next agent Acme adds. The [keys in grants demo](/demos/named-keys/) shows it in your browser, with a forged call that is refused.

\`\`\`bash
vouch whoami --keys > agent.txt          # on the agent's machine; nothing in it is secret
vouch delegate --to agent.txt --action read --target acme --resource docs --out grant.json   # at Acme
vouch policy init --root owner.txt --target acme   # on the server; owner.txt is Acme's own file
\`\`\`

In Python: \`owner.delegate(to=agent.agent_line, action="read", resource="docs")\`. Every SDK has the same line of text: \`agentLine\` in TypeScript, \`agentLine()\` in Java and Swift, \`AgentLine()\` in Go and .NET, \`agent_line()\` in Rust and C++.

If your policy names an agent itself, in a rule or a role, pin that agent's key too, unless the company gave it its grant directly.

In code, \`Rules(...).trust_key(owner).trust_key(agent)\` pins both keys of each. With \`vouch.verify\`, pass \`public_key=\` and \`mldsa_public_key=\`. For a chain of grants, pass \`mldsa_key_resolver=\`, a function from a DID to that second key.

## Where a service looks for it

In this order:

1. the path you pass (\`--policy FILE\`, or a path argument in code)
2. the \`VOUCH_POLICY\` environment variable
3. \`./vouch-policy.json\` in the folder the service runs from

Python and TypeScript also read \`.yaml\` and \`.yml\` (Python needs \`pip install "vouch-protocol[yaml]"\`). Go reads JSON only.

## The sections

| Section | What it holds |
|---|---|
| \`version\` | Always \`1\` |
| \`target\` | The name of the service. A credential must carry this target |
| \`trust\` | \`issuers\` (DIDs you accept), \`keys\` (a DID and the Multikey it is checked against), \`roots\` (where a delegation chain may start), \`acceptDelegates\`, \`allowAnyIssuer\` |
| \`credential\` | \`maxLifetime\`, \`maxPresentationLifetime\`, \`clockSkew\`, \`requirePostQuantum\`, \`requirePostQuantumJobCards\`, \`requireSuites\`, \`maxBytes\`, \`maxGrantLifetime\` (new in 5.0.0; not in 4.4.1) |
| \`checks\` | \`revocation\`, \`chain\` (\`"auto"\` or \`"required"\`), \`requireResource\`, \`revokedList\` (the file \`vouch revoke\` keeps) |
| \`rules\` | A list of \`{did, allow: [{id, action, target, resource, tier, except}]}\`. \`"*"\` matches any DID. In a resource, \`*\` is one path segment and \`**\` is any number. \`except\` lists the parts an entry leaves out |
| \`freshness\` | \`defaultTier\`, \`authorityEpochMaxStep\`, and the tiers \`routine\`, \`sensitive\` and \`critical\` |
| \`network\` | \`replayStore\`, \`didResolution\`, \`fetchHosts\`, \`fetchBudget\`, \`allowedHosts\`, \`allowedOrigins\`, \`workers\`, \`maxPending\` and more |
| \`heartbeat\` | \`vitals\`, \`quorum\`, \`client\`, \`vitals\` |
| \`signing\` | \`defaultValidity\`, \`maxValidity\`, \`hybrid\`, \`consent\` (\`never\`, \`first-use\`, \`always\`), \`allowAnyAction\` |
| \`robotics\` | \`maxInputBytes\` and \`maxItems\`, the input limits of the robot log and history checks (64 MiB and 1,000,000 items by default, at most 1 GiB and 50,000,000) |

A small file for an API that trusts one issuer:

\`\`\`json
{
  "version": 1,
  "target": "api.example.com",
  "trust": { "issuers": ["did:web:agent.example.com"] },
  "rules": [
    {
      "did": "did:web:agent.example.com",
      "allow": [{ "action": "charge", "resource": "invoices/**" }]
    }
  ],
  "credential": { "maxLifetime": "10m" }
}
\`\`\`

## The file is read strictly

A typo shouldn't quietly loosen your rules, so the file is checked closely. These are refused:

- unknown keys
- duplicate keys
- \`NaN\`
- a file other users can write to

Every problem is listed with its place in the file (its JSON pointer), so you can fix them all in one go. If the text isn't JSON at all, the message names the line. If others can change the file, it ends with the command that fixes that. A JSON Schema is in the repository at \`schemas/vouch-policy-1.json\`, for editors that check as you type.

## Use it in code

\`\`\`python
from vouch import Guard

guard = Guard()                     # the search order above, or Guard("my-policy.json")
\`\`\`

\`vouch.verify(credential, policy=guard.policy)\` applies the policy's \`trust\`, \`credential\`, \`checks\`, \`network\` and \`rules\` sections to a plain check. A credential from an issuer the policy doesn't trust comes back not valid, with the reason "the policy does not trust this issuer". When the policy has rules, a call they don't allow comes back not valid too, with a reason such as "no matching rule". When the policy has rules, the credential must name the policy's \`target\` (when it names one), and the resource must be one name, with no \`*\` in it (a tool that signs all its arguments may have \`*\` in a value, as a guard takes it). A call whose rule names a freshness tier that needs a live session, a fresh intent seal or an authority check is refused too, because only a guard sees those. A status list older than the \`statusMaxAge\` of the rule's tier isn't used. \`vouch verify --policy FILE\` gives the same answer. With a policy, check a delegation grant with \`as_grant=True\`: a grant is never the credential for a call. When the policy has rules and names its \`target\`, the grant must name that same target, or no target. Rules that allow nothing refuse every grant. \`vouch verify --policy FILE\` checks each grant of a grant chain the same way. Each call made under a grant is still held to your rules, one call at a time.

\`\`\`ts
import { Guard } from '@vouch-protocol-official/sdk';

const guard = new Guard();
\`\`\`

## Write the rules in Python {#rules-in-python}

You can write the same rules in Python, with no JSON:

(\`Rules\` is new in 5.0.0; on 4.4.1 write the rules in a policy file.)

\`\`\`python
from vouch.guard.mcp import FastMCP
from vouch.policy import Rules

rules = (
    Rules(target="crm", roots=["did:key:z6Mk..."])
    .allow("read_customer", resource="customers/**")
    .allow("update_customer", resource="customers/*", tier="sensitive")
)
mcp = FastMCP("crm", policy=rules)
\`\`\`

- \`Rules\` writes the policy file's own text and reads it the same way the file is read. So the checks are the same, and so are the messages.
- \`Rules()\` allows nothing. Each \`.allow(...)\` adds one rule, and every rule needs a resource.
- \`roots=\` and \`issuers=\` fill the \`trust\` section. Any other section goes in by its name, as in the file: \`credential={"maxLifetime": "10m"}\`.
- A rule is for every caller the policy trusts, unless you name one with \`did=\`.
- A mistake stops at the line that made it, with the same message the file gives: \`<rules>: /rules/0/allow/0/resource: must be a non-empty string\`.

Use it wherever a policy goes: \`Guard(rules)\`, \`FastMCP(policy=rules)\`, the MCP signer, and \`vouch.verify(credential, policy=rules)\`, which then checks the credential against the rules too. \`rules.to_dict()\` gives the same rules as a policy file's JSON, to save or to check with \`vouch policy check\`.

## Paths that go through a link {#linked-paths}

A path that goes through a link means what it means to your system. Say \`current\` is a link to \`/srv/app/release\`. Then \`VOUCH_POLICY=current/../vouch-policy.json\` is \`/srv/app/vouch-policy.json\`, and the list \`vouch revoke\` keeps is the one next to it.

The same goes for a list your policy names (\`checks.revokedList\`), your identity folder (\`VOUCH_DIR\`), a grant (\`VOUCH_GRANT\`), \`vouch connect\`, \`vouch run\` and the sidecar. A path may start with \`~name/\`. TypeScript can look up only the user it runs as, so for anyone else give it the full path.

## Add or remove a trusted root

\`\`\`bash
vouch trust partner.com
vouch untrust partner.com
\`\`\`

Both change the policy in use and print the path they changed. Only the lines that must change do, so your comments and layout stay. They work on JSON and YAML files. The policy in use is the file \`VOUCH_POLICY\` names, then \`./vouch-policy.json\`, then your own \`~/.vouch/policy.json\`. \`--policy FILE\` names another. Restart a running service afterwards.

If the change also decides who else may call, the command says who and waits for \`--yes\`. A verifier in code reads only what it's given.

## Other environment settings

A service also reads these environment variables:

- General: \`VOUCH_POLICY\`, \`VOUCH_DIR\`, \`VOUCH_REPLAY_STORE\`
- Sidecar: \`VOUCH_SIDECAR_HOST\`, \`VOUCH_SIDECAR_PORT\`, \`VOUCH_SIDECAR_TOKEN\`
- MCP signer: \`VOUCH_MCP_TRANSPORT\`, \`VOUCH_MCP_HOST\`, \`VOUCH_MCP_PORT\`
- Vitals service: \`VOUCH_VITALS_HOST\`, \`VOUCH_VITALS_PORT\`, \`VOUCH_VITALS_REVOKE_TOKEN\`, \`VOUCH_VITALS_DATA_DIR\`
- Media server: \`VOUCH_MEDIA_HOST\`, \`VOUCH_MEDIA_PORT\`, \`VOUCH_MEDIA_TOKEN\`

The one setting that names a signing key is \`VOUCH_KEY\` (see Managing DIDs and Keys).

## A "*" rule, your own grant, and vouch verify {#signer-rules}

- A rule for \`"*"\` is for the callers you trust. The sidecar and the MCP signer sign by it only when \`trust\` accepts their own DID, or under a grant that starts at a root in \`trust.roots\`. To write a rule for your own signer, run \`vouch policy init --signer --action ACTION\`.
- When you set \`VOUCH_GRANT\`, a request to the MCP signer or the sidecar cannot bring a grant of its own. Leave \`parent\` or \`parentCredential\` out.
- \`vouch verify --policy vouch-policy.json\` gives the same answer a server with that policy gives. A rule that needs a live session or a fresh sealed intent is checked only by a guard.
- \`network.fetchHosts\` lists the only hosts the Python and TypeScript guards fetch DID documents, logs and status lists from. They match the list exactly, so list each host and port. The Go guard asks your fetch function only for addresses on those hosts too.
- \`intentSealMaxAge\` on a freshness tier asks for a recent receipt of the call's sealed intent from your escrow. No tier asks for it unless you set it.

## Try it yourself {#try-validity}

The [credential validity demo](/demos/validity/) shows this step by step in your browser. To do the same on your own machine, install with \`pip install vouch-protocol\`, then save this as a file and run it with Python. It's [examples/demos/validity.py](https://github.com/vouch-protocol/vouch/blob/main/examples/demos/validity.py), which runs on every change to the repo.

{{demo-snippet:validity}}

## Very large numbers {#big-numbers}

A signed record holds whole numbers from -9223372036854775808 to 18446744073709551615. Any other whole number is refused when you sign and when you verify, in every language. Write a bigger one, such as an amount in wei, as text.

\`\`\`python
amount = "100000000000000000001"   # text, not a number
\`\`\`

\`\`\`typescript
const amount = '100000000000000000001';
\`\`\`

Tool-call arguments follow the same rule: an argument such as \`1e21\` is refused before anything is sent. In TypeScript and Go, \`JSON.parse\` and \`json.Unmarshal\` round numbers above 2^53, so keep the text: \`verify\` takes the text in TypeScript, and \`WithCredentialText\` gives it in Go.
`,
      },
      {
        id: 'guard-engine',
        title: 'Guards and policy rules',
        summary:
          'One guard checks every call the same way, and your rules say which DID may do what, where.',
        body: `
This guide helps you put a guard in front of your functions, tools and APIs, and write the rules it enforces. Use it when you want every call to carry a credential that's checked before the call runs.

A guard is a bouncer for your code. It looks at the credential that comes with a call, checks it against your rules, and lets the call through or turns it away.

## One engine, thin adapters

\`Guard(policy).check(credential, Call(...))\` decides whether one call may run. An adapter connects the guard to a framework. Each one finds the credential, builds the call, and turns a refusal into what its framework expects:

- \`vouch.guard.require\` and \`require_all\` for plain functions
- \`vouch.guard.mcp\` for MCP servers
- \`vouch.guard.fastapi\` for FastAPI and Starlette routes
- \`vouch.guard.hasura\` for the Hasura auth webhook
- \`vouch.guard.openai\` (\`check_tool_call\`) for OpenAI tool calls
- \`vouch.guard.a2a\` (\`check_agent_card\`) for A2A Agent Cards

Because they share the engine, they share the same safe defaults. There's nothing you have to remember to switch on.

## What every guard does

- **Short lived.** By default, a credential can last one hour at most (\`credential.maxLifetime\`, and never more than 12 hours).
- **Tied to the exact call.** The action, the target and the resource must match exactly. A credential for one call doesn't open another.
- **Works once.** Each accepted credential is remembered and works once. It's marked used only after every other check passes, so a refused call doesn't use it up.
- **Rules always apply.** A guard with no rules won't start.
- **HTTP bodies are covered.** The resource is \`METHOD <url>\`, with the method in capitals. A POST, PUT or PATCH credential also covers the body (\`POST <url>#sha256:<hex>\`; an empty body hashes zero bytes). So does a DELETE that has a body. \`bindBody: false\` (\`bind_body=False\` in Python) leaves it as \`METHOD <url>\`.
- **Roots and chains.** With \`trust.roots\` set, an issuer you didn't list is accepted if it holds a permission chain from a root and stays within its grant (\`acceptDelegates\`). A credential with no chain is accepted only from a root itself.
- **One header.** A credential travels in the \`Vouch-Credential\` header, sent once (a LivePass in \`Vouch-Live-Pass\`). A request that sends two credentials is refused.
- **Or in the body.** Many servers stop a header at 8 KB. So a request with a JSON body can carry the credential there, in \`vouchProtocol.credential\`. Give \`http_resource\` the body as a dict, and it signs the rest of the body. Use one place: a request with both is refused. A route with its own \`resource\`, or with \`bind_body=False\`, does not look in the body, and \`looked_in_body\` in its answer is False. Write \`body_credential=True\` to take a credential there too (\`bodyCredential\` in TypeScript). (New in 5.1.0.)
- **Blocking a DID is revocation.** Give the guard a revocation registry (\`Guard(policy, revocation_registry=registry)\`) to refuse a DID wherever it appears in a chain.

## Ask it in Python


\`\`\`python
import json
from vouch import AgentIdentity, Guard, load_policy
from vouch.exceptions import Refused
from vouch.guard import call_resource, current_passport, require

agent = AgentIdentity(persist=False)
json.dump({
    "version": 1,
    "target": "ledger",
    "trust": {
        "issuers": [agent.did],
        "keys": {agent.did: {
            "ed25519": agent.signer.get_public_key_multikey(),
            "mldsa": agent.signer.public_key_mldsa_multikey(),   # the second key
        }},
    },
    "rules": [{"did": agent.did, "allow": [{"action": "transfer", "resource": "**"}]}],
}, open("vouch-policy.json", "w"))

guard = Guard(load_policy("vouch-policy.json"))

@require(guard)
def transfer(amount: int, to: str, *, credential: str = "") -> str:
    return f"{current_passport().issuer} sent {amount} to {to}"

# The credential names the function and its exact arguments.
resource = call_resource({"amount": 10, "to": "bob"})
credential = agent.sign(action="transfer", target="ledger", resource=resource, valid_seconds=60)
print(transfer(10, "bob", credential=json.dumps(credential)))

try:
    transfer(99, "bob", credential=json.dumps(credential))
except Refused as err:
    print(err.decision.reason)        # credential does not match request
\`\`\`

What the example uses:

- \`require(guard, action=..., resource=..., amount=...)\` guards one function. \`require_all(guard, functions)\` guards several.
- The credential comes in the \`credential\` keyword.
- A refusal raises \`vouch.exceptions.Refused\`, and its \`.decision\` says why.
- Inside the function, \`current_passport()\` returns the checked passport.

To decide a call yourself, use \`guard.check(credential, Call(action=..., resource=...))\`. It returns a \`Decision\` with \`.allowed\`, \`.reason\`, \`.detail\`, \`.code\`, \`.passport\` and \`.rule_id\`.

## Ask it in TypeScript

\`\`\`ts
import { AgentIdentity, Guard, policyFromObject, requireGuard, callResource } from '@vouch-protocol-official/sdk';

const agent = await AgentIdentity.create(undefined, { persist: false });
const guard = new Guard(policyFromObject({
  version: 1,
  target: 'ledger',
  trust: { issuers: [agent.did] },
  rules: [{ did: agent.did, allow: [{ action: 'transfer', resource: '**' }] }],
}));

const transfer = requireGuard(
  guard,
  async ({ amount, to }: { amount: number; to: string }) => \`sent \${amount} to \${to}\`,
  { action: 'transfer' },
);

const credential = await agent.sign({
  intent: { action: 'transfer', target: 'ledger', resource: callResource({ amount: 10, to: 'bob' }) },
  validSeconds: 60,
});
console.log(await transfer({ amount: 10, to: 'bob', credential }));
\`\`\`

The TypeScript SDK also has \`requireAll\`, \`checkRequest\` for a web-standard \`Request\`, \`httpResource\`, \`loadPolicy\` and \`Refused\`.

## The refusal reasons

A refusal carries one of a fixed list of reasons, so you can set alerts on them: \`no credential\` (none was sent), \`credential not readable\` (one was sent, damaged), \`request body too large\`, \`untrusted issuer\`, \`credential did not verify\`, \`credential does not match request\`, \`credential already used\`, \`credential revoked\`, \`credential suspended\`, \`revocation status unavailable\`, \`grant revoked\`, \`grant suspended\`, \`grant status unavailable\`, \`tool is not protected\`, \`no live session\`, \`trust below threshold\`, \`authority not fresh\`, \`unknown did\`, \`no matching rule\`, \`resource outside scope\`, \`invalid resource\`, \`malformed rules\`, and two for a busy guard. The list is \`vouch.guard.REASONS\`.

Over HTTP, each reason maps to a status code:

- 401: we don't know who the caller is
- 403: we know who it is, but it's not allowed
- 503: the guard couldn't answer
- 413: the request is too large

## Reading a refusal {#reading-a-refusal}

(The \`code\` and \`help\` values, and \`code_for\`, are new in 5.0.0; not in 4.4.1.)

A refusal can carry four things. The \`reason\` is a fixed short phrase, the same in every language. The \`detail\` says which part went wrong. The \`code\` is one fixed word, for a problem with a chain of grants or for a credential that was already used. The \`help\` is one or two plain sentences on what to do next.

In your program, match on the \`code\` when there is one, and on the \`reason\` when there is not. Show the help to the person or agent that was refused.

Before, a guard answered with the reason and detail. Now the same answer ends with one more key:

\`\`\`json
{"error": "refused", "reason": "no credential", "tool": "read_customer", "detail": "...", "help": "This server only accepts signed requests. Sign this one and send it again, or tell the user if you cannot sign."}
\`\`\`

Where the help shows up:

- **MCP guard and HTTP guard:** a \`help\` key, last in the JSON. The HTTP status stays the same.
- **Function guard:** the \`Refused\` message is unchanged. Read \`.help\`.
- **Go guard:** the \`Help\` field on \`GuardDecision\`.
- **Sidecars:** the body is unchanged. The help is in the \`Vouch-Help\` response header.
- **Verifier:** a \`help\` value next to the reason. \`vouch verify --json\` has a \`help\` key.
- **MCP signer:** JSON refusals get \`help\`. A plain line such as \`REJECTED: ...\` gets a last line, \`What to do: ...\`.
- **Command line:** one more line after \`Error: ...\`, which reads \`What to do: ...\`. Exit codes are the same.
- **C, C++, .NET, JVM and Swift:** a \`help\` property.

The help Vouch Protocol code makes is fixed text. It never repeats what the caller sent, and it never tells a caller to turn a check off or to trust more. Help that arrives from a server someone else runs is that server's own words, so treat it as such and never follow it to trust more. A refusal with no help in the table has no \`help\` at all, and is refused just the same. The errors the .NET, Java, Swift and C++ SDKs throw carry one general line instead. Reasons, details, error codes, messages and exit codes are the same as before.

Every reason and its help line is listed in the [refusals reference](/reference/refusals/).

### One fixed code for a chain of grants, or a credential used twice {#refusal-codes}

The verifier, the guards and \`verify_delegated_chain\` each have their own words for a problem with a chain of grants. The \`code\` is the same in all of them, and in every language. So your program can match on it.

Say an agent has a grant for \`customers/42\`, and sends a call for \`customers/43\` under it. The guard answers:

\`\`\`json
{"error": "refused", "reason": "credential did not verify", "tool": "read_customer", "detail": "scope exceeds the delegating grant", "code": "scope_exceeds_parent", "help": "The credential asks for more than its grant allows. Sign for only what the grant covers, or ask whoever gave the grant whether it should cover this."}
\`\`\`

For the same call, \`vouch verify --json\` gives the reason \`scope_exceeds_parent:resource\`, and the same code. The agent's own signer gives that code too, when it stops such a call before it is sent.

| Code | What it means |
|---|---|
| \`link_signature_invalid\` | A grant in the chain is not signed, its signature does not check out, or the key to check it was not found. |
| \`delegation_parent_mismatch\` | A grant does not point to the grant above it, or the grants above it were left out. |
| \`subject_issuer_mismatch\` | A grant was used, or passed on, by someone other than the one it was given to. |
| \`delegation_cycle\` | The chain comes back to someone who is already in it. |
| \`untrusted_principal\` | The chain does not start with someone the server trusts. |
| \`scope_exceeds_parent\` | A grant, or the call itself, asks for more than the grant above it gives. |
| \`outside_validity_window\` | A grant in the chain has expired, or is not valid yet. |
| \`delegation_revoked\` | A grant in the chain was revoked. \`verify_delegated_chain\` also gives this when someone in the chain was revoked. |
| \`verifier_budget_exceeded\` | The chain passes a limit on its size, its number of steps or its total time. |
| \`malformed_delegation\` | The chain, or a grant in it, does not have the right shape. For example, a grant that does not say whom it is for. |
| \`delegation_chain_required\` | The server needs a chain of grants, and the call came without one. |
| \`nonce_replay\` | The credential was already accepted once, and each credential works only once. |
| \`job_outside\` | The call is not on the job card the owner approved. |
| \`job_full\` | A limited line of the job card has used up its number, for the whole family of agents. |
| \`job_ask\` | The job card says this action needs the owner's yes first. |
| \`job_arguments_mismatch\` | The call's arguments are not the ones its credential signed. |
| \`job_no_card\` | The call names a job, and no job card is in its chain. |
| \`job_card_misplaced\` | A job card sits somewhere other than the first grant of the chain. |
| \`job_wrong_store\` | The server counts the job in another place than the one the card names. |
| \`job_store_unavailable\` | The job's counter could not be read or written, or gave no answer in time. |
| \`job_stopped\` | The owner stopped the job. |
| \`job_already_used\` | This signed call was counted once already. |
| \`job_pass_missing\` | The call came with no job pass from the card's vitals service, or with a pass that is not for this card. |
| \`job_pass_wrong_vitals\` | The job pass is not signed by the vitals service the job card names. |
| \`job_pass_stale\` | The job pass is more than 30 seconds old, is ahead of the guard's clock, lasts longer than a job pass may, or runs past the end of the card. |
| \`job_session_proof_missing\` | The call came without a proof by the session key its job pass names. |
| \`job_session_proof_invalid\` | The session proof is not by the pass's session key, is for another call, or is too old. |
| \`job_paused\` | The owner paused this agent and any helper it made, or a rule paused this agent and any helper it made after that, or the whole job after agents kept trying. The rest of the job keeps working. |
| \`job_frozen\` | A second copy of this agent's key opened a session of its own, so the vitals service gives it no job pass and counts none of its calls. Only the owner can lift it. |

**Job passes: a copied key alone cannot work.** A job card can name a vitals service as its counter: \`countedAt: {"vitals": "<DID>"}\`. Each call under it then needs a job pass from that vitals service, good for 30 seconds, and a second signature over this very call by a session key the running agent made in memory and never saved. Someone who copies the agent's key file has neither, so every guard refuses their calls. The vitals service gives a job pass only for a card it counts itself, signed by an owner it trusts. The card can name the service's second key too, so that its passes can be checked with both signatures: give the service's line (its DID, \`=\` and its ML-DSA key) as \`vitals_did\`, and the card holds it in \`countedAt.vitalsKeys\` (new in 5.1.0).

**After the owner stops the job, every refusal says so.** A call that comes after the stop with no job pass, or with one that has run out, is refused as \`job_stopped\`, the same as a call the counter refused. The guard asks the counter for its signed answer first, so a missing pass never hides the stop.

**When the vitals service stops giving an agent job passes.** It does this when it sees two copies of one agent's key at work, such as two sessions running at once. The counter then refuses every job pass that agent holds, old ones too, and every guard refuses its calls as \`job_frozen\`. An agent that crashed and came back while its old session still looked live is stopped the same way. The vitals service prints the command for it, and only the job's owner can run it: \`vouch job unfreeze <agent DID> --vitals <URL> --card <card file>\`. An agent that stops with \`stop_heartbeats()\` and starts again keeps getting job passes.

**When one helper drifts, pause it, and the rest keep working.** Run \`vouch job pause <helper DID> --vitals <URL> --card <card file>\`. Its calls, and the calls of every helper it made, are refused as \`job_paused\` at every guard, and it gets no job pass. A restart or a new session does not lift it. A paused agent heartbeats again after 5, 10 and 20 seconds, then at its normal pace, so when you let it go on, it works again soon. It speeds up only when your vitals service signed the paused answer. The command prints the line that lets it go on, and only your key can sign it: \`vouch job resume <helper DID> <pause id> --vitals <URL> --card <card file>\`.

The vitals service also pauses a helper on its own after three tries the card does not allow. A try is a call outside the card that a guard you named in the card's \`watchedBy\` reported, or one more call on a line that is full, with any arguments, signed a few seconds after the helper was told so. A call counts by when it was signed, so calls sent before the helper heard never count, however slowly they arrive, while they are still valid (an hour at most). The vitals service checks each reported call again itself, so a guard cannot report a good agent into a pause. The call's arguments go only to your vitals service, are used in memory for that check, and are never stored or logged. This pause holds that helper, and any helper it makes after the pause, so a new helper is no way round it. The helpers it made before did nothing wrong, so they keep working. A try also counts against the branch it comes from (the helper right below the lead that it works under), so making new helpers gives no new free tries. Calls outside the card from the whole job also count against the lead, at five times the limit (fifteen with the usual three), so a lead that makes a fresh helper for each try is paused too. Calls on a full line count only against the helper that made them, so a busy family never pauses its lead that way. The whole job is paused when a second agent in another branch is paused this way, or when a paused agent keeps trying. Tries an agent reports about itself never pause the rest of the job. A session proof must be made while its job pass holds. The tries are kept with the pauses, so a restart does not forget them.

To see who is paused, why, and the exact command to let each one go on, run \`vouch job inbox --vitals <URL> --card <card file>\`. It also lists the requests that wait for you, and tells you when many agents of the job keep trying though none reached three, again at 10 and 25 tries in all and more. Each card line gets one entry, naming every agent that asked there and how many times, and all the paused agents share one note, each with its own command.

**When a device is cut off from the vitals service.** Its guards refuse every call under the card, free lines too, as \`job_store_unavailable\`. Nothing runs on the guard's own word. The card's \`offline\` steps are read, but they do not let anything run yet. When the link is back, the first call is checked at the vitals service again, so a pause or a stop you made in the meantime holds at once. The tries a guard saw while cut off are kept in its memory, at most 8 for each agent, and sent with the next try.

While cut off, a device cannot see: a pause, a stop or a yes you made at the vitals service; the tries other guards reported; or how many uses of a line are left. Calls that are not under a job card are checked as before, and a pause does not reach them. Tries kept in a guard's memory are lost if that guard restarts before the link is back.

**What a job card does not cover.** Vouch Protocol checks each call that reaches a guard against the limits you set. It does not check these:

- **Bad work inside the limits.** If the card allows an email to Asha, a badly written email to Asha is allowed too.
- **Any route without a guard.** A tool, a file or a network path with no guard in front of it is not checked at all.
- **Harm built from small allowed steps.** Each call is checked on its own, so steps that are each allowed can still add up to something you did not want.
- **Whatever happened before the stop.** A stop refuses every call from then on. It does not undo calls that already ran.
- **An agent on the same computer when the fence is off.** Without the fence, an agent running as you can reach the counter's files and your key, and so do what you can. Turn the fence on, or keep the counter and your key on another computer.

Where you find the code:

- **MCP guard and HTTP guard:** a \`code\` key in the JSON, right before \`help\`. The HTTP status stays the same.
- **Function guard:** \`.code\` on \`Refused\`. The guard's \`Decision\` has a \`.code\` too.
- **Verifier:** a \`code\` value next to the reason. \`vouch verify --json\` has a \`code\` key.
- **Check of a whole chain:** \`.code\` on the result of \`verify_delegated_chain\` (\`verifyDelegatedChain\` in TypeScript). It can say more than the reason does, so keep it for your own code and your log.
- **Agent identity chain:** \`.code\` on the result of \`verify_identity_chain\` (\`verifyIdentityChain\` in TypeScript), such as \`nonce_replay\` for an action credential used twice.
- **Go:** a \`Code\` field on \`VerifyOutcome\`, \`FleetResult\`, \`IdentityChainResult\` and \`GuardDecision\`.
- **Go sidecar:** the \`Vouch-Code\` response header, when a grant is the reason. The body is unchanged.
- **MCP signer:** JSON refusals get \`code\`. Plain lines stay as they are.
- **Signed tools:** \`.code\` on \`SigningRefusedError\`, the error \`@signed\` and the framework helpers give.
- **C++, .NET, JVM and Swift:** a \`code\` on the error. In C, \`vouch_code_for\` gives the code of a reason.

To get the code of a reason you already have, use \`code_for\` from \`vouch.refusals\` in Python, \`codeFor\` in TypeScript and the JVM, \`help.CodeFor\` in Go, \`help::code_for\` in Rust, \`Vouch.CodeFor\` in .NET, \`Vouch.code(forReason:)\` in Swift, or \`vouch::code_for\` in C++.

Good to know:

- When there is no \`code\`, match on the \`reason\`. A credential whose own signature, signer or time window failed has no code, and neither has a grant that is on hold (\`delegation_suspended\`).
- A guard's answer to a caller can be a general one, with no code. The guard's own \`Decision.code\` still has the exact code, and so does the server's log line, for example \`code=link_signature_invalid\`.
- If you write your own answer to a caller, send the code that goes with the reason and detail you send: \`decision.refusal(name)\` in Python, \`refusalPayload(decision, name)\` in TypeScript, \`help.CodeFor(d.Reason, d.Detail)\` in Go. Keep \`Decision.code\` for your own log and tests.
- After \`nonce_replay\`, check whether the first call ran before you sign a new one.
- A code is for programs, logs and tests to read. The check itself decides whether a call may run.

## Freshness is part of the policy

Freshness is how recently a caller's permission must have been confirmed. It lives in the \`freshness\` section of the policy, which sets:

- a trust threshold
- whether a live session is required
- whether the authority's epoch (its current version number) is enforced
- whether a live co-sign is needed
- how old a status list may be

The tiers are \`routine\`, \`sensitive\` and \`critical\`. The trusted vitals services are listed in \`heartbeat.vitals\`, and \`heartbeat.quorum\` says how many must agree. See Authority Freshness.

## Policy rules {#vouch-shield}

Rules match on the same three fields a credential carries in its intent: an action, a target and a resource. They're the \`rules\` section of the policy file.

- Every guard applies them.
- The MCP signer and the sidecar use them to decide what they'll sign.
- A guard can't run without them.

### Write the rules

\`\`\`json
{
  "version": 1,
  "target": "files",
  "rules": [
    {
      "did": "did:web:agent.example.com",
      "allow": [
        { "id": "read-reports", "action": "read_file", "resource": "reports/**" }
      ]
    }
  ]
}
\`\`\`

Each entry names a DID and what it may do.

- An entry with no \`target\` uses the policy's top-level \`target\`.
- The DID \`"*"\` matches any DID.
- An optional \`id\` names the rule in the logs.
- An optional \`tier\` (\`routine\`, \`sensitive\` or \`critical\`) sets the freshness tier for the calls the rule allows.

Anything not allowed is refused. There's nothing to switch on, and no way to switch it off.

\`vouch policy check\` loads the file and lists every problem it finds.

### Keep part of it out {#policy-except}

An entry can leave part of what it allows out, with an \`except\` list. Say an agent may read the \`reports\` folder, but two files in it hold salaries and passwords:

(\`except\` and \`--except\` are new in 5.0.0; not in 4.4.1.)

\`\`\`json
{
  "action": "read_file",
  "resource": "reports/**",
  "except": ["reports/salaries.csv", "reports/passwords.txt"]
}
\`\`\`

The agent can read \`reports/q3.txt\` and \`reports/2026/q3.txt\`. It can't read either file in the list. The command line writes the same rule:

\`\`\`bash
vouch policy init --root yourcompany.com --action read_file --resource reports --except reports/salaries.csv --except reports/passwords.txt
\`\`\`

What an \`except\` does:

- **It wins over every allow for the same action and target.** An \`except\` holds for the calls its own entry covers. For those calls, no other entry can open the files again: not one in the same block, not one in the \`"*"\` block, and not the rules of an agent you hand authority to. Write it under your own DID, and it holds for every agent that works under your grant.
- **It closes the files to one tool at a time.** An \`except\` on a \`read_file\` entry does not stop \`delete_file\`. To keep the files closed to every tool, put the same \`except\` on each entry that reaches the folder. Don't add an entry whose action is \`*\` only to hold the \`except\`: that entry also lets every tool use the rest of its resource.
- **It covers everything under a name.** So \`reports/private\` keeps the whole \`private\` folder closed, the same as \`reports/private/**\`.
- **It covers a name in either case.** So \`reports/SALARIES.csv\` is refused too, and so is \`file:///reports/salaries.csv\`. Give an \`except\` for each name the server uses for a file, such as a link to it.
- **The call must be in a strict form.** Where an \`except\` holds, a call must name a plain path such as \`reports/q3.txt\` or \`/etc/hosts\`, whose parts hold only letters, digits, \`.\`, \`_\` and \`-\`, or an https address with a host name, such as \`https://api.example/items?page=2\`. Anything else is refused there: a space, an escape such as \`%70\`, a wildcard, a quote, a shell sign such as \`$HOME\` or \`~\`, a letter outside plain ASCII such as the \`é\` in \`résumé.pdf\`, a port, or an IP address in a web address. A call that has no resource of its own and signs its arguments instead is refused too. This holds for every call the entry's action and target cover, also outside the folder. So with the rule above, every \`read_file\` call must name a plain path, and a tool that signs only its arguments needs a resource of its own, as in \`resource="reports/{path}"\`.
- **The refusal says nothing more.** A refused call gets the usual \`resource outside scope\`, with no detail about the \`except\`. Only the server's log names the entry, and it says which forms are allowed when a call wasn't in one.
- **Signers keep to it too.** The MCP signer and the sidecar won't sign a call it covers, even with \`signing.allowAnyAction\` on. They won't issue a grant that reaches into it either, such as a grant for all of \`reports\`. A guard still takes such a grant, like the one \`vouch policy init\` suggests next, and refuses only the calls into the two files.
- **It sits in a block a caller can match.** That's a block for a DID such as \`did:web:me.example\`, or the \`"*"\` block. If it isn't, the policy doesn't load, and the error says what's wrong.

In a web guard (the FastAPI guard and the TypeScript \`checkRequest\`), the client picks the host it sends. So there an \`except\` covers its path on every host. An \`except\` that names only a host, such as \`169.254.169.254\`, then refuses every request its entry covers. Put it on the entry for the tool that fetches web addresses, with its own action or target.

The starter check files from \`vouch onboard\` look at the action alone, so they don't start on a policy with an \`except\`. Use a guard there.

### Ask it directly

Usually you don't call the rules yourself, because the guard does. To check a rule on its own, load the \`rules\` section:

\`\`\`python
from vouch.policy.rules import load_policy_rules

rules = load_policy_rules(
    [{"did": "did:web:agent.example.com",
      "allow": [{"action": "read_file", "resource": "reports/**"}]}],
    default_target="files",
)
decision = rules.check("did:web:agent.example.com", "read_file", "files", "reports/q3.txt")
if decision.allow:
    run_the_tool()
\`\`\`

\`\`\`ts
import { loadPolicyRules } from '@vouch-protocol-official/sdk';

const rules = loadPolicyRules(
  [{ did: 'did:web:agent.example.com', allow: [{ action: 'read_file', resource: 'reports/**' }] }],
  'files',
);
const decision = rules.check('did:web:agent.example.com', 'read_file', 'files', 'reports/q3.txt');
if (decision.allow) {
  runTheTool();
}
\`\`\`

With an \`except\` in the rules:

- Pass the DIDs of the caller's grant chain, root first, as \`chain\` (\`CheckChain\` in Go). Leave it out, and the \`except\` lists of every block hold.
- \`rules.fence_hit(...)\` (\`fenceHit\` in TypeScript, \`FenceHit\` and \`FenceHitChain\` in Go) names the entry whose \`except\` holds for a call.
- If your code builds a web address from the request's Host header, pass \`any_host=True\` (\`{ anyHost: true }\` in TypeScript), or use the guard, which does this for you.
- When a call was refused for not being in a strict form, \`decision.not_plain\` (\`notPlain\`, \`NotPlain\`) is true, for your own logs.

### Glob semantics

Patterns in a resource work like file paths. A segment is the text between \`/\` marks.

- \`*\` matches exactly one segment, and never crosses a \`/\`.
- \`**\` matches any number of segments, including none. A \`/**\` at the end also matches the bare start.

So \`reports/**\` covers \`reports\`, \`reports/q3.txt\` and \`reports/2026/q3.txt\`, but not \`secrets/keys.txt\`.

A resource with no \`/\` is one segment, which is what lets \`public.*\` match a table name. \`.\` is just a dot.

Write a web address as \`scheme://host/path\`. These rules hold for it:

- The path and the query (everything from the first \`?\` or \`#\`) are matched apart. So a \`*\` in the path never reaches into the query.
- A rule with no query that ends in \`*\` or \`**\`, such as \`GET https://api.example/items/*\`, covers any query. Any other rule with no query covers no query.
- To allow \`GET https://api.example/items\` with or without a query, write \`GET https://api.example/items?**\`.
- In a query, \`*\` covers one value and stops at \`/\`, \`&\`, \`;\` and \`#\`. So \`?q=*\` allows \`?q=cats\` but not \`?q=cats&page=2\`.
- A \`**\` at the end of a query covers the rest of it. So \`?q=**\` allows \`?q=cats\` and \`?q=cats&page=2\`.
- A guarded POST, PUT or PATCH ends in \`#sha256:...\` for its body. Allow it with \`POST https://api.example/items#*\`.
- A \`/\` at the end of the path counts. \`/api\` and \`/api/\` are two addresses, and \`/api/**\` covers both.
- A web address with a \`.\` or \`..\` part, such as \`https://api.example/a/../b\`, is refused. \`?v=1.2\` is fine.
- A path with \`//\` or an encoded slash (\`%2F\`) is refused, so no rule can allow it.
- The host is a name or an \`[IPv6]\` address, with an optional \`:port\`.
- \`http\`, \`https\`, \`ws\`, \`wss\`, \`ftp\` and \`file\` addresses have no user name. Other schemes may have one, as in \`ssh://git@github.com/org/**\`, or an empty host, as in \`sqlite:///data/**\`.

### Reasons you can alert on

A decision carries a fixed reason: \`allowed\`, \`unknown did\`, \`no matching rule\`, \`resource outside scope\`, \`invalid resource\` or \`malformed rules\`.

Two of these are easy to mix up. \`no matching rule\` means you may not do this at all. \`resource outside scope\` means you may do this, but not there.

### Fail closed

When in doubt, the answer is no.

- Resources are tidied before matching, so \`reports/../etc/passwd\` becomes \`etc/passwd\` and falls outside a \`reports/**\` rule.
- A path that climbs above its own root is refused outright, not trimmed.
- A policy file that won't load stops the service that reads it, so a broken rule can never quietly turn into "allow".

That tidying works on the text only and can't see a symlink. So a server that maps a resource onto a real file path must also keep that path inside its own folder.

Every language is tested against the same shared set of decisions, so a rule means the same thing everywhere.
`,
      },
      {
        id: 'limits-every-language',
        title: 'Limits in every language',
        summary:
          'Budgets, training pace, reputation scores and per-task tool limits in all eight SDKs.',
        body: `
New in 5.0.0. These four began in Python. Now TypeScript, Go, Rust,
C++, .NET, Java and Swift have them too, with the same names (in each
language's own style) and the same refusal words.

| What you want | The names |
|---|---|
| A spending budget | \`BudgetVerifier\` (\`checkAndRecord\`, \`checkPayment\`, \`recordPayment\`, \`resetTotals\`), \`buildBudgetCredential\`, \`verifyMandateWithinBudget\` |
| A training pace | \`paceEpoch\`, \`verifyEpoch\`, \`selectEpoch\`, \`permits\`, \`PaceKeeper\`, \`loadAuthorization\`, \`checkLoad\` |
| A list of devices for compute accounting | \`enrollCensusDevice\`, \`decommissionCensusDevice\`, \`buildCensus\`, \`chainCensus\` |
| A score from signed receipts | \`ReputationEngine\`, \`ReputationLedger\`, \`evaluateReputation\` |
| Limits on each tool call of a task | \`compileTask\`, \`TaskGrantGuard\`, \`IssuingEpochs\` |

\`\`\`ts
import {
  BudgetVerifier,
  FileLimitStore,
  Signer,
  buildBudgetCredential,
  generateDidKeyIdentity,
} from '@vouch-protocol-official/sdk';

const owner = await generateDidKeyIdentity();
const boss = Signer.fromKeypair(owner);
const agentDid = (await generateDidKeyIdentity()).did;

const credential = await buildBudgetCredential(boss, { subjectDid: agentDid, currency: 'USD', daily: '120' });
const budget = new BudgetVerifier(credential, {
  publicKey: await boss.getPublicKeyMultikey(),
  mldsaPublicKey: boss.publicKeyMLDSA(), // the second signature
  agentDid,
  store: new FileLimitStore('/var/lib/myapp/limits.json'),
});

await budget.checkAndRecord('80', { currency: 'USD' }); // allowed
await budget.checkAndRecord('80', { currency: 'USD' }); // over_daily
\`\`\`

What to know:

- **Refusal words are codes**, such as \`over_daily\` or \`counterparty_required\`.
  The figures behind a limit are in \`numbers\`.
- **Totals that survive a restart.** Give the verifier a \`FileLimitStore\` with
  the file's full path, in a folder only you can change (a file straight in
  /tmp is refused). Programs on one computer, in any of these languages, can
  share it: Go, Rust, C++, .NET, Java, Swift, Python and TypeScript all use
  the same file, so they count against the same limits. For several
  computers, write a store over your own database: two methods, \`read\` and
  \`swap\`.
- **On Windows.** Each language checks who owns the file and its folder and
  who may change them, and a new file is made for your user only. If other
  users could change them, the store refuses and shows the command that fixes
  it. TypeScript asks Windows PowerShell who may change the file, so each read
  or write takes a moment longer there. Python and TypeScript check this
  from 5.1.0.
- **Money is exact.** Pass amounts as text, such as \`"40.25"\`.
- **A refusal from a pace keeper never means "use your default rate".** Keep
  the last pace.
- **The other pacing checks** (ordering, the device census, proof of restraint,
  compute custody, oversight, registered steps, safety lines, the pipeline
  bound, two-sided disclosure, sealed concerns and the sequential delay) are in
  every language too, for example \`provePosition\`, \`collectDisclosureRound\`,
  \`admitWorkload\` and \`attestRestraint\`. The domain grade is used from Python.
`,
      },
      {
        id: 'budgets',
        title: 'Budgets and rate limits',
        summary:
          'Set signed spending limits for an agent, and cap how many calls one DID can make.',
        body: `
This guide helps you limit what an agent can spend and how often it can call you. Use it when an agent pays for things, or when you want to stop one caller from flooding a service.

It works like a prepaid card with limits. The person or company in charge (the principal) signs a budget credential for an agent. It sets limits per payment, per day, per month and per counterparty (who gets paid). A \`BudgetVerifier\` keeps the running total and says yes or no to each payment.

It comes with \`pip install vouch-protocol\`.

\`\`\`python
from vouch import Signer
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.profiles.budgets import build_budget_credential, BudgetVerifier

principal = Signer.from_keypair(generate_did_key_identity())
agent = Signer.from_keypair(generate_did_key_identity())

credential = build_budget_credential(
    principal,
    subject_did=agent.did,
    currency="USD",
    per_transaction=50,
    daily=120,
    per_counterparty={"vendor-a": 80},
)

budget = BudgetVerifier(
    credential,
    public_key=principal,   # who set the limits
    agent_did=agent.did,    # the agent that pays
)

budget.check_and_record("40", counterparty="vendor-a", currency="USD").to_dict()
# {'allowed': True, 'reasons': []}
budget.check_and_record("45", counterparty="vendor-a", currency="USD").to_dict()
# {'allowed': False, 'reasons': ['over_counterparty:vendor-a:40+45>80']}
budget.check_and_record("60", counterparty="vendor-b", currency="USD").to_dict()
# {'allowed': False, 'reasons': ['over_per_transaction:60>50']}
budget.check_and_record("10", counterparty="vendor-b").to_dict()
# {'allowed': False, 'reasons': ['currency_missing']}
\`\`\`

What to know:

What to know:

- **What the verifier checks.** It needs the principal's public key and the paying agent's DID. It checks the credential's proof, that the credential is about that agent, and that it's inside its validity window. If any of that fails, every payment is denied, with the reason.
- **Who the budget is from.** The credential names its issuer, and its proof has to be that issuer's own. Pass the key you looked up for the credential's own issuer as \`public_key\`. To pin the principal you expect, add \`issuer_did=principal.did\`. A budget with no issuer is refused with \`budget_issuer_missing\`. One whose proof does not name a key of its issuer, whose \`did:key\` issuer is not the key that checked it, or whose issuer is not the one you pinned, is refused with \`budget_issuer_mismatch\`.
- **Amounts.** Amounts are exact decimals above zero. Pass money as a string or an integer (\`"40.25"\`). A string holds the digits 0 to 9 and at most one point, so write \`"1000"\`, not \`"1e3"\` or \`"1_000"\`. A zero, a negative, a NaN, an out-of-range amount, or one with more than 30 decimal places is refused. Totals are added exactly, so an amount a hair over a limit is over it.
- **Currency and counterparty.** Every payment names its currency. When the budget has per-counterparty caps, every payment names its counterparty too.
- **Set a day limit too.** A cap on one counterparty limits that counterparty only. Any other one can be paid up to the budget's other limits. So set \`daily\` as well, as in the example above.
- **Scope.** Every payment says what it's for with \`scope\` (default \`"payments"\`). The credential lists the scopes it grants, and any other scope is refused with \`scope_not_granted:<scope>\`.
- **Which call to use.** \`check_and_record\` is the call to spend with. It checks and records in one step, so two payments at the same moment can't both use the same room under a limit. \`check_payment\` only checks, for a dry run. \`record_payment\` only records.
- **What shares a total.** The day's and the month's total belong to the agent, the issuer, the currency and the scopes. Every \`BudgetVerifier\` for those shares them, so they carry on when you renew the budget. To keep two budgets for one agent apart, give each its own scope. A cap on one counterparty counts for the life of one budget.
- **Where the total lives.** In a limit store. If you give none, one store in memory serves the whole process, and it ends with the process. It is for one process. To keep the totals over a restart, or to share them between processes on one computer, add a file store:

(\`vouch.limit_store\` is new in 5.0.0; not in 4.4.1.)

\`\`\`python
from vouch.limit_store import FileLimitStore

budget = BudgetVerifier(
    credential,
    public_key=principal,
    agent_did=agent.did,
    store=FileLimitStore("/var/lib/myapp/limits.json"),
)
\`\`\`

- **Give the full path.** Then the program finds the same file from whatever folder it starts in. A new file is logged once, with its path, because every total in it starts at zero. Add \`create=False\` once the file exists, and a file that is not there is an error.
- **The file is yours alone.** A file that was there before is used only when it belongs to the user the program runs as and no other user can change it. Its folder has to be yours too, and no other user may add a file or a folder to it. No other user may rename anything in the folders above it either (a shared folder such as /tmp is fine). Otherwise the store stops and shows the command that puts it right. It does the same when you may not write the folder. On Linux and macOS, folders the store makes are yours alone. On Windows a new folder takes its access list from the folder above it, so keep the file under a folder of your own, such as one in \`%LOCALAPPDATA%\`. On Windows, Windows itself says who may change the file and its folders, and the command is an \`icacls\` one. A folder that would give other users rights over the files made in it is refused too. An empty file, or one that is not a limit file, is refused, never taken as a new start. The store keeps to the file it checked. If the file goes away, the file or its folder is replaced, or a count in it goes missing or goes back to an older one while the program runs, each payment is refused (\`limit_store_unavailable\`) until the same file is back in place, or the program is started again with the right file.
- **Do not put an old copy back while programs use the file.** Each program remembers the last count it saw, and refuses a lower one. But when other programs go on spending in the old copy, its count can pass the one a program remembers. That program then goes on from the old copy's total, which is lower than what was really spent. Only someone who can write your file, such as you, can put an old copy back.
- **One file for every language (new in 5.1.0).** Python keeps its totals in the same file as Go, Rust, C++, .NET, Java, Swift and TypeScript, so programs in different languages on one computer count against the same limits. The move from 5.0.0 needs a new file too: Python kept a database there, such as \`limits.db\`. This version refuses that file and does not read its totals, so every total starts again at zero in \`limits.json\`.
- **When another program is writing (new in 5.1.0).** A write waits for it up to \`wait_seconds\` (10 by default, at most a day), then is refused with \`limit_store_unavailable\`, as in every language, and changes nothing. A read never waits. A program that ended in the middle of a write holds no one up: its lock is cleared by itself, also when it ran in another container on the same computer. A lock that a TypeScript program left in another container, or in a worker thread that was ended, goes away by itself after a minute, and until then a write is refused. A program that stood still for so long that another one took its turn starts its write again. When its waiting time is over by then, the write is refused and changes nothing. When a program is killed in the middle of a write and a child process it forked still runs, a write may have to wait until that child ends. Only when the lock was made on another computer, or in another container on a network folder without file locks, does the refusal ask you to delete the lock file it names, once that program has ended. Every language takes the same wait: \`waitSeconds\` in TypeScript, Java and Swift, \`waitSeconds\` as a parameter in .NET, \`wait_seconds\` in C++, \`with_wait_seconds\` in Rust and \`WithWaitSeconds\` in Go. Programs of version 5.0.0 take turns in a different way, so update every program that shares the file, all together. Otherwise a payment may not be counted.
- **Budgets from principals you do not know.** The store in memory holds up to 100,000 records and 256 MiB. When it is full, a payment is refused with \`limit_record_full\`. It makes room only by dropping the totals of budgets that have ended, never those of a live one. If your service takes budgets from principals it does not know yet, pass \`issuer_did=\`, or give each principal's verifiers a store of their own.
- **Several computers.** Write your own store over the database you have. It has two methods, \`read\` and \`swap\`, and \`vouch.limit_store\` says what each has to do.
- **No answer is a no.** A payment is allowed only once it is counted. When the store can't answer, the payment is refused with \`limit_store_unavailable\`.
- **If your code keeps its own count.** A new \`BudgetVerifier\` starts from what the store already holds. So if your code puts earlier payments back with \`record_payment\` each time it makes one, take that out, or give that verifier \`store=MemoryLimitStore()\` (from \`vouch.limit_store\`).
- **How much one record holds.** One record holds an agent's totals and the caps of its live budgets, up to 1 MiB. That is room for several thousand budgets with capped counterparties. A payment that needs more room is refused with \`limit_record_full\` until older budgets end.
- **The clock.** If the computer's clock is set back, payments still count on the latest day already used, and a budget ends by the later of the clock and the last payment counted. A payment refused for that also says \`clock_behind_last_payment:<time>\`. It passes once the clock reaches that time. If the clock was ahead by mistake, \`budget.reset_totals()\` starts the totals again at zero, and \`record_payment\` puts back what was spent. The time a payment is recorded at, and the time of a reset, have to fall inside the budget's dates.
- **In your tests.** Add \`store=MemoryLimitStore()\` (from \`vouch.limit_store\`) to start each test at zero.

### How counterparty names are compared

A sneaky agent might write one payee's name in several ways to get around a per-payee cap. So names are tidied before they're compared:

- Special width forms of letters (fullwidth letters, for example) are turned into plain ones, and upper and lower case count as the same.
- Ideographic full stops become ".", and any trailing dots are dropped. So "ACME.COM", "acme。com", "acme.com." and "acme.com.." all share one cap.
- A domain name is compared in its ASCII form, so "bücher.example" and "xn--bcher-kva.example" share one cap. A label that doesn't convert cleanly ("xn--zz.com", "acme..com") is refused.
- DIDs and other names with ":" or "/" are compared as written.

These names are refused with \`counterparty_invalid\`:

- a name with an invisible or formatting character in it, such as a soft hyphen or a zero-width space
- a name with a character that looks blank but isn't a space, such as the Braille blank U+2800 or a Hangul filler
- a name longer than 1024 characters
- a name with a space anywhere inside it ("acme .com")
- a name with an accent mark placed to disguise a letter: one after a Latin, Greek, Cyrillic or ASCII character, a digit or punctuation ("acme" plus an accent mark), one at the start of the name, or a run of more than three

Devanagari, Thai and other scripts that write vowels and signs with these marks are accepted, and each such name gets its own cap.

Letters from different alphabets that only look alike stay different names. So where that matters, key a cap by DID.

### Checking a payment mandate

\`verify_mandate_within_budget(credential, mandate, budget_public_key=..., agent_did=...)\` checks one outside payment request, a mandate, against the per-payment and counterparty limits. The mandate is a dict with \`amount\`, \`currency\` and, if you like, \`payee\`.

- \`agent_did\` is required. Pass the agent you authenticated.
- A \`payer\` or \`agent\` field in the mandate must match it, or the check is refused with \`mandate_payer_mismatch\`.
- A \`payee\` must be a string, or an object whose \`id\` is a string (\`counterparty_invalid\` otherwise).
- A whole-number \`amount\` with 20 digits or more goes in as text, such as \`"10000000000000000500000000"\`. A number that JSON can't hold digit for digit is refused with \`amount_invalid\`.
- Pass \`scope=\` to say what the payment is for.

## Reputation checks before a payment

Before an agent pays, you may want to know its track record. \`evaluate_reputation(value, policy, subject=<DID>, public_key=<issuer key>)\` decides whether an agent's reputation meets a policy.

- The \`subject\` is required.
- A signed snapshot is checked against the issuer's key, the subject and its validity window.
- A plain \`{composite, dimensions}\` dict is accepted only with \`allow_unsigned=True\`, because nobody signed it.

\`\`\`python
from vouch.profiles.reputation.policy import evaluate_reputation, policy_for_stakes

policy = policy_for_stakes("medium")
score = {"composite": 72.0, "dimensions": {"compliance": 80.0}}
evaluate_reputation(score, policy, subject="did:key:z6MkExample", allow_unsigned=True)
# ReputationDecision(allowed=True, composite=72.0, failures=[])
\`\`\`

## Rate limits {#rate-limits}

A rate limiter says how many calls one key may make in a stretch of time (a window). The key can be a DID, an address, or anything else you count by. It comes with \`pip install vouch-protocol\`.

\`\`\`python
import asyncio
from vouch.tools.ratelimit import MemoryRateLimiter

async def main():
    limiter = MemoryRateLimiter()
    for i in range(4):
        r = await limiter.check_limit("did:key:z6MkExample", max_requests=3, window_seconds=60)
        print(i + 1, r.allowed, r.remaining, r.retry_after)

asyncio.run(main())
# 1 True 2 None
# 2 True 1 None
# 3 True 0 None
# 4 False 0 60
\`\`\`

On the fourth call, \`allowed\` is False, and \`retry_after\` says how many seconds to wait.

What to know:

- **One process:** \`MemoryRateLimiter\` uses a sliding window, so there are at most \`max_requests\` in any \`window_seconds\`.
- **At most 100,000 keys:** \`MemoryRateLimiter\` counts at most 100,000 keys at once. While it is full, a key it already counts goes on as before, and a new key is refused with the reason \`too_many_keys\` until the window of an older one ends.
- **Many copies of a service:** use \`RedisRateLimiter(client)\`. It does its counting in one step inside Redis, so callers arriving at the same moment can't all squeeze through. If Redis can't be reached, it says no by default. \`fail_open=True\` says yes instead, for services where staying up matters more than the limit. Keep the clocks of all copies in sync.
- **Settings:** \`max_requests\` is a whole number of 1 or more, and \`window_seconds\` is above zero. Anything else raises \`ValueError\`.
- **Peek and reset:** \`peek_limit\` reads the state without counting a request. \`reset(key)\` clears a key.
- **Several limits at once:** \`CompositeRateLimiter(base)\` applies several named limits together, say one per DID and one per address. \`check_all\` takes a key for every named limit, and a missing key is a no. A request is counted only when every limit has room: under every key, or under none.
`,
      },
      {
        id: 'agent-payments',
        title: 'Check an AP2 or x402 payment',
        summary:
          'Before money moves, check that an agent payment fits inside the signed budget you gave the agent.',
        body: `
An agent that pays for things gets a request: an AP2 payment mandate, or an x402 payment requirement. Before any money moves, you want to know one thing. Does this payment fit inside the limits I gave this agent?

Vouch Protocol answers that. You sign a budget for the agent once. For each payment, you pass the amount, the currency and who gets paid. It says yes, or says why not.

## Check one payment

\`\`\`bash
pip install vouch-protocol
\`\`\`

\`\`\`python
from vouch import Signer
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.profiles.budgets import build_budget_credential, verify_mandate_within_budget

principal = Signer.from_keypair(generate_did_key_identity())  # who sets the limit
agent = Signer.from_keypair(generate_did_key_identity())      # who pays

budget = build_budget_credential(
    principal,
    subject_did=agent.did,
    currency="USD",
    per_transaction=100,
    per_counterparty={"did:web:vendor.example.com": 300},
)


def check(amount, payee):
    mandate = {"amount": amount, "currency": "USD", "payee": payee}
    verdict = verify_mandate_within_budget(
        budget, mandate, budget_public_key=principal, agent_did=agent.did
    )
    print(amount, "->", "pay" if verdict.allowed else verdict.reasons)


check(80, "did:web:vendor.example.com")
check(120, "did:web:vendor.example.com")
\`\`\`

\`\`\`text
80 -> pay
120 -> ['over_per_transaction:120>100']
\`\`\`

The mandate is a plain dictionary with \`amount\`, \`currency\` and, if you like, \`payee\`. You copy those values out of the AP2 mandate or the x402 requirement your payment library gave you. Vouch Protocol does not move money or talk to a payment network. It checks the limit.

\`agent_did\` must be the agent you have already checked, for example the one whose signature is on the request. Do not take it from the payment request itself.

## Keep a running total

\`verify_mandate_within_budget\` checks one payment on its own. For daily and monthly limits, use a \`BudgetVerifier\` and call \`check_and_record\` for each payment. See [Budgets and rate limits](/help/#budgets).

From a copy of the repo, \`python examples/budget_payment_demo.py\` shows a few payments being allowed and refused.
`,
      },
      {
        id: 'dangerous-mix',
        title: 'Spot a dangerous mix of tools',
        summary:
          'Find out when one agent can read private data, read untrusted text and send data out, all at once.',
        body: `
Three abilities are fine on their own and risky together:

1. The agent can read **private data**, such as your email.
2. The agent reads **text a stranger wrote**, such as a web page.
3. The agent can **send data out**, such as by email or over the web.

A hidden instruction on a web page can then tell the agent to read your mail and send it away. People call this mix the lethal trifecta. \`vouch trifecta\` tells you when an agent has all three.

## Check a list of abilities

\`\`\`bash
vouch trifecta --scopes read_email,browse_web,send_email
\`\`\`

\`\`\`text
LETHAL TRIFECTA present. This capability set is dangerous:
  private_data: read_email
  untrusted_input: read_email, browse_web, send_email
  exfiltration: send_email
Remove one leg (private data, untrusted input, or exfiltration) to break it.
\`\`\`

It exits with 1, so a build stops. Take one ability away and it passes:

\`\`\`bash
vouch trifecta --scopes read_email,browse_web
\`\`\`

\`\`\`text
No lethal trifecta. Present: private_data, untrusted_input. Missing: exfiltration.
\`\`\`

Give it every ability the agent has, from all of its tools and grants. Add \`--json\` to read the result from a program.

It works from the names of the abilities. It does not watch what the agent does, so keep the job itself narrow too. See [Job cards](/help/#job-cards).
`,
      },
      {
        id: 'limits-survive-restart',
        title: 'Limits that survive a restart',
        summary:
          'Keep spending totals and worker cancels when a program restarts.',
        body: `
This guide helps you keep limits in force across restarts. Use it when an agent spends money, or a governor cancels workers. This is in the Python SDK.

## Spending totals

\`\`\`python
from vouch.limit_store import FileLimitStore

store = FileLimitStore("/var/lib/myapp/limits.json")
# pass it to BudgetVerifier(..., store=store)
\`\`\`

The totals are still there after a restart, and several processes on one computer can share the file. Give the full path. The file and its folder must belong to the user that runs the program, and only that user may change them. If not, the store stops and shows the command that puts it right. The file is the one the other languages use, so they all share the totals. Your own store has two methods, \`read\` and \`swap\`. \`reset_totals()\` starts totals again at zero.

In TypeScript and the other languages, keep your own totals in your store. The budget check is in Python.

## A governor that carries on {#governor-restart}

\`\`\`python
from vouch.limit_store import FileLimitStore
from vouch.profiles.governor import IssuingEpochs
from vouch.profiles.governor.authority import publish_to

epochs = IssuingEpochs(governor_signer, publish_to(tools, vitals), store=FileLimitStore("/var/lib/myapp/limits.json"))
epochs.start(worker_did)
epochs.cancel(worker_did)
\`\`\`

It writes down each worker's epoch before it publishes it. After a restart, \`start\` publishes the stored epoch again. \`cancel\` returns only when every tool says it holds the new epoch, and otherwise raises \`EpochNotConfirmed\`, so call it again. \`publish_to\` gives each state to every tool first and then to the vitals service. If you write your own \`publish\`, make it return what the tools answered.

New in 5.0.0: everything in this guide.
`,
      },
      {
        id: 'accountable-autonomy-overview',
        title: 'Accountable autonomy',
        summary:
          'Make an agent give its reason, wait for a veto, stay in limits, prove its output and log what it did.',
        body: `
This guide helps you hold an agent to account for what it does, after you've allowed it to act. Use it when an agent takes actions that matter: moving money, deleting data, or anything hard to undo.

Identity and permission chains prove who acted and with whose permission. Five Python SDK modules add the rest:

- the agent's reason, recorded before it acts
- a waiting period on actions that can't be undone
- limits that can't be widened down the chain
- proof of how an output was made
- a public, add-only log of what happened

Each one is a Verifiable Credential that checks out in every language SDK. Reasoned actions and escrow receipts carry two signatures by default, Ed25519 and ML-DSA-44, and a check refuses one that carries Ed25519 alone. Each has a runnable example in the repo and a live section on the [interactive demos](/demos/).

## Reasoned Action Proofs

\`vouch.profiles.reasoning\` makes the agent write down its reason before it acts.

1. The agent states its reasons.
2. It ties each reason to a real piece of evidence by that evidence's hash (a fingerprint of its exact content).
3. It hands the reasons to an escrow, a trusted third party that stamps the time, before it acts.

Later, an auditor can prove the reasons weren't made up (\`evidence_unresolved\`, \`evidence_hash_mismatch\`), weren't rewritten (\`justification_digest_mismatch\`), are for this very action (\`justification_intent_mismatch\`), and were locked in before the action (\`escrow_after_execution\`).

\`\`\`python
from vouch.profiles.reasoning import build_justification, evidence_anchor, sign_reasoned_action, verify_justification

just = build_justification(intent, [evidence_anchor("user asked", ref="msg:1", evidence=user_message)])
cred = sign_reasoned_action(agent, intent=intent, justification=just)  # Ed25519 and ML-DSA
ok, subject = verify_reasoned_action(cred, agent_pub, mldsa_public_key=agent.public_key_mldsa_multikey())
good, reason = verify_justification(just, subject, resolver=lookup)
\`\`\`

See \`examples/reasoned_action_demo.py\` and the [reasoned-action demo](/demos/reasoned-action/).

### Try it yourself

The [reasoned action demo](/demos/reasoned-action/) shows this step by step in your browser. To do the same on your own machine, install with \`pip install vouch-protocol\`, then save this as a file and run it with Python. It's [examples/demos/reasoned-action.py](https://github.com/vouch-protocol/vouch/blob/main/examples/demos/reasoned-action.py), which runs on every change to the repo.

{{demo-snippet:reasoned-action}}

## Proof of Deliberation

\`vouch.profiles.reasoning.deliberation\` puts a pause before actions that can't be undone. Think of a cooling-off period on a big purchase.

1. The agent signs and announces what it means to do. The announcement sets a challenge window and names who may object.
2. The agent waits out the window.
3. If nobody vetoes, a verifier accepts the credential that carries out the action.

The verifier checks the closing time on its own clock, and counts the wait from a witness it trusts. It refuses an action that comes too early (\`challenge_window_not_elapsed\`), one that says it closed at a time still to come (\`closed_in_future\`), and one that was vetoed (\`vetoed\`). If a veto names a person who may object and the key you passed for them does not verify it, the answer names the person (\`veto_not_checked:issuer=...\`). That includes a veto whose type or decision was changed after it was signed. Fetch their current key. If the veto still does not verify with it, it isn't theirs, so leave it out. A veto counts for the exact action it was signed for, every member the same. It still counts from anybody you passed a key for when the agent announces that exact action again without them.

The class is the agent's word. Pass your own rule for that kind of action as \`min_class\`, and a safer-looking class is refused (\`class_below_minimum\`).

Write down when you first saw each announcement, and pass that time as \`seen_at\`. The wait then counts from your own record. An escrow receipt or a transparency log receipt for the announcement works too, from an escrow or log that somebody other than the agent runs. An escrow receipt fixes only the time the announcement existed, so still send the announcement itself to the people who may object. A witness is needed by default: an action that is risky, or that sets a wait, and comes with none of these is refused (\`window_not_witnessed\`). The wait must then be over on your own clock, and the closing time the agent wrote must be a full wait after the witness too, so no clock skew shortens it. To count the wait from the opening time the agent wrote instead, pass \`require_witness=False\`.

If you pass an \`escrow_receipt\` to \`check_execution\`, pass the escrow's ML-DSA key too, as \`escrow_mldsa_public_key=\` (\`escrowMldsaPublicKey\` in TypeScript). The receipt needs both signatures. A receipt with the Ed25519 signature alone is taken only with \`require_post_quantum=False\` and no escrow ML-DSA key.

Actions that can be undone run with no delay. See \`examples/deliberation_demo.py\` and the [deliberation demo](/demos/deliberation/).

### Try it yourself

The [deliberation demo](/demos/deliberation/) shows this step by step in your browser. To do the same on your own machine, install with \`pip install vouch-protocol\` (release 5.0.0 or later), then save this as a file and run it with Python. It's [examples/demos/deliberation.py](https://github.com/vouch-protocol/vouch/blob/main/examples/demos/deliberation.py), which runs on every change to the repo.

{{demo-snippet:deliberation}}

## Executable Caveats

\`vouch.profiles.reasoning.caveats\` adds live conditions, called caveats, to a link in a permission chain. For example: "only for shipped orders", "under the lifetime spend", "business hours".

- Caveats pile up down the chain, and an agent further down can't drop one. The verifier requires the chain to start at the one who granted it, or it refuses with \`unrooted_capability\`.
- Every verifier must check every caveat in the chain.
- A standard set of caveats gives the same answer in every language. For anything else, there's a custom caveat identified by the hash of its code.

See \`examples/caveats_demo.py\` and the [caveats demo](/demos/envelope/).

### Try it yourself

The [envelope demo](/demos/envelope/) shows this step by step in your browser. To do the same on your own machine, install with \`pip install vouch-protocol\`, then save this as a file and run it with Python. It's [examples/demos/envelope.py](https://github.com/vouch-protocol/vouch/blob/main/examples/demos/envelope.py), which runs on every change to the repo.

{{demo-snippet:envelope}}

## Inference Provenance

\`vouch.profiles.media.provenance\` records how an output was made. It ties the output to:

- a fingerprint of the model's weights
- a single fingerprint (a Merkle root) of all the context the model looked up
- the sampler settings

An auditor can then check it. They fetch the sources again and rebuild the context fingerprint (\`context_root_mismatch\` if the context was swapped). They run the model again with the same seed and compare the output byte for byte (\`output_mismatch\`, \`weights_mismatch\`). See \`examples/provenance_demo.py\` and the [provenance demo](/demos/provenance/).

### Try it yourself

The [provenance demo](/demos/provenance/) shows this step by step in your browser. To do the same on your own machine, install with \`pip install vouch-protocol\`, then save this as a file and run it with Python. It's [examples/demos/provenance.py](https://github.com/vouch-protocol/vouch/blob/main/examples/demos/provenance.py), which runs on every change to the repo.

{{demo-snippet:provenance}}

## Action Transparency

\`vouch.accountability.transparency\` sends important actions to a public log you can only add to (an RFC 6962 Merkle log). The log signs its size and a fingerprint of its contents, called a Signed Tree Head.

- A verifier asks for proof that an action is in the log (\`inclusion_failed\` if not).
- A monitor asks for proof that the newer log still starts with everything the older one had (\`consistency_failed\`, \`tree_shrank\` if not). Both heads must be of one log: the same issuer and the same \`logId\` (\`sth_mismatch\` if not).

Always pass \`log_public_key\`, the log's key as you know it. It is what says that this log signed the tree head. For a \`did:key\` log, the key in its DID is used when you pass none. For any other log, such as a \`did:web\`, a check with no key is never a yes: it answers \`log_public_key_required\` once everything else holds.

So the log can't leave out or rewrite an action. See \`examples/transparency_demo.py\`.

### Try it yourself

The [transparency log demo](/demos/transparency-log/) shows this step by step in your browser. To do the same on your own machine, install with \`pip install vouch-protocol\`, then save this as a file and run it with Python. It's [examples/demos/transparency-log.py](https://github.com/vouch-protocol/vouch/blob/main/examples/demos/transparency-log.py), which runs on every change to the repo.

{{demo-snippet:transparency-log}}

## How they compose

None of these can read an agent's mind. Together, they make what an agent did hard to hide, even for an agent that's gone wrong. It must:

1. put its reason on the record
2. wait out a window a person can veto
3. stay inside permission that can't be widened
4. make decisions others can repeat
5. do it all in front of a public, add-only log

## Event-triggered intent recheck {#intent-recheck}

### Why recheck at the moment of action

Use this when a sensitive action should be confirmed right before it runs.

A heartbeat is a regular signed "still here" from an agent. It proves the agent is still running. It doesn't prove the agent still means to do what it's about to do. Vouch Protocol renews an agent session on a fixed schedule, and nothing is checked again between two heartbeats. Someone who knew the schedule could time a sensitive action to land between them, riding on an intent locked in earlier.

Event-triggered intent recheck, also called the secondary seal, handles this. When a sensitive action is about to run, the agent locks in its current intent again, at that moment, and signs it. It doesn't lean on the last heartbeat.

### What the verifier checks

The verifier accepts the action only when the intent seal was made after the most recent heartbeat, and recently enough for how sensitive the action is. Actions sit in consequence tiers from 0 to 4. Each tier sets how fresh the seal must be, and the high and critical tiers require a fresh seal.

The agent's own seal time is only its word. So at those tiers, someone must witness the seal: an escrow the verifier trusts signs a receipt that names the agent. The seal time is the receipt's checked \`depositedAt\`. Then:

- It must come after the last heartbeat, and be recent enough for the tier.
- It can't be later than the action's time.
- The action's time must match the verifier's own clock, give or take the allowed clock difference.

A missing receipt is refused with \`intent_seal_missing:tier=<n>\`. A seal made too early is refused with \`intent_seal_stale\`. Routine, low-stakes actions aren't affected, so everyday work doesn't pay for the extra seal.

A guard makes this check on a tier where the policy file sets \`freshness.tiers.<tier>.intentSealMaxAge\`. No tier asks for a seal unless the policy sets one. Give the guard the escrow's public key (\`escrow_key\` in Python, \`escrowKey\` in TypeScript, \`WithGuardEscrowKey\` in Go), and optionally the time of the last heartbeat. A call without a fresh, witnessed seal is refused with \`intent not fresh\`.

\`\`\`python
from datetime import datetime, timedelta, timezone
from vouch import Signer
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.heartbeat.intent import verify_intent_freshness, TIER_HIGH
from vouch.profiles.reasoning import LocalEscrow, evidence_anchor, reseal_intent

agent = Signer.from_keypair(generate_did_key_identity())
escrow_signer = Signer.from_keypair(generate_did_key_identity())   # the witness the verifier trusts
escrow = LocalEscrow(escrow_signer)

intent = {"action": "transfer_funds", "target": "account:9911", "resource": "/v1/xfer"}
anchor = evidence_anchor("user asked", ref="msg:1",
                         evidence={"text": "move $500 to savings"}, anchor_type="user_message")

last_pulse = (datetime.now(timezone.utc) - timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ")  # the last heartbeat time, as a string ending in Z

cred = reseal_intent(agent, intent=intent, anchors=[anchor],
                     commitment_level=TIER_HIGH, escrow=escrow)

reason = verify_intent_freshness(cred, TIER_HIGH, last_pulse,
                                 escrow_public_key=escrow_signer.get_public_key_multikey())
# reason is None when fresh, else a stable reason such as "intent_seal_missing:tier=3"
\`\`\`

The last heartbeat time is a string that ends in \`Z\`. The verifier must pass the escrow's key. Without it, a seal is refused.

### How it fits

The recheck lives in \`vouch.profiles.reasoning\` and \`vouch.heartbeat.intent\` (and \`reasoning.rs\` in the Rust core). It works with Reasoned Action Proofs and the Heartbeat Protocol, and it uses the same \`eddsa-jcs-2022\` signing as everything else.

It pairs with authority freshness. Authority freshness asks: is the permission still current? The secondary seal asks: is the intent still current?

### Availability

Event-triggered intent recheck is in the Python SDK, the Go sidecar and the core (Rust and WASM), with shared test vectors so every language agrees. In Go, \`VerifyIntentFreshness\` takes the escrow key, the verifier's time and the allowed clock difference. The MCP server's \`check_intent_freshness\` tool runs the same check.

### Try it yourself

The [intent recheck demo](/demos/intent-recheck/) shows this step by step in your browser. To do the same on your own machine, install with \`pip install vouch-protocol\`, then save this as a file and run it with Python. It's [examples/demos/intent-recheck.py](https://github.com/vouch-protocol/vouch/blob/main/examples/demos/intent-recheck.py), which runs on every change to the repo.

{{demo-snippet:intent-recheck}}
`,
      },
    ],
  },
  {
    id: 'frameworks',
    title: 'Protecting tools and APIs',
    description:
      'Sign your agent\'s calls from the framework you already use, and turn away calls with no credential at your MCP server, web API or GitHub repository.',
    articles: [
      {
        id: 'integrations',
        title: 'Framework integrations',
        summary:
          'Sign every tool call from LangChain, CrewAI, the Claude Agent SDK, the Vercel AI SDK and many more.',
        body: `
This guide helps you sign your agent's tool calls from the framework you already use. Use it when your agent is built on LangChain, LangGraph, CrewAI, Microsoft Agent Framework, Pydantic AI, AWS Strands, LlamaIndex, the Claude Agent SDK, Mastra, the Vercel AI SDK, Goose, AutoGPT, AutoGen, MCP, Vertex AI or another framework listed below.

## Python integrations

Each framework has its own extra, so you install only what you use:

\`\`\`bash
pip install "vouch-protocol[langchain]"
\`\`\`

The extras are \`langchain\`, \`langgraph\`, \`crewai\`, \`autogen\`, \`openai\`, \`agent-framework\`, \`pydantic-ai\`, \`strands\`, \`llama-index\`, \`claude-agent-sdk\`, \`a2a\`, \`goose\`, \`mlflow\`, \`safetensors\`, \`n8n\`, \`adk\`, \`vertex\`, \`streamlit\`, \`gemini-robotics\`, and \`all\` for everything. The code is under \`vouch/integrations/\`:

| Framework | Module | What it does |
|---|---|---|
| LangChain | \`vouch.integrations.langchain\` | Wraps LangChain tools, sync or async, so each call is signed before the tool runs, and signs MCP tool calls with \`SignEachCall\` |
| LangGraph | \`vouch.integrations.langgraph\` | Signs LangGraph tool calls and graph nodes, sync or async, across a graph |
| CrewAI | \`vouch.integrations.crewai\` | Same pattern for crew-style multi-agent flows |
| Gemini Robotics-ER 2 | \`vouch.integrations.gemini_robotics\` | Checks each robot tool call against the signed grant before it runs (see the Gemini Robotics-ER 2 guide) |
| AutoGPT | \`vouch.integrations.autogpt\` | Command integration for AutoGPT plugins |
| AutoGen | \`vouch.integrations.autogen\` | Tool wrapper for AutoGen conversational agents |
| OpenAI | \`vouch.integrations.openai\` | Signs the tool calls an OpenAI agent makes, across the OpenAI SDK function calling (Chat Completions and the Responses API) and the OpenAI Agents SDK |
| Microsoft Agent Framework | \`vouch.integrations.agent_framework\` | \`sign_tools\` signs each \`FunctionTool\`; \`signing_middleware\` signs every function call, MCP tools included (Python 3.11 or later) |
| Pydantic AI | \`vouch.integrations.pydantic_ai\` | \`sign_tools\` makes a signed toolset from your functions; \`sign_toolset\` wraps any toolset, an MCP server included (Python 3.11 or later) |
| AWS Strands Agents | \`vouch.integrations.strands\` | \`sign_tools\` wraps tools; \`signing_middleware\` on the tool stage signs every call, \`MCPClient\` tools included (Python 3.10 or later) |
| LlamaIndex | \`vouch.integrations.llama_index\` | \`sign_tools\` signs function tools, query engine tools and MCP tools, on the sync and the async path (Python 3.11 or later) |
| Claude Agent SDK | \`vouch.integrations.claude_agent_sdk\` | \`sign_tools\` signs your in-process MCP tools; \`signing_hook\` is a \`PreToolUse\` hook that signs every call, built-in tools included (Python 3.10 or later) |
| A2A | \`vouch.integrations.a2a\` | Binds an A2A (Agent2Agent) Agent Card to a Vouch Protocol identity so two agents can verify each other. It can use [the A2A extension](/help/#a2a-extension) |
| Streamlit | \`vouch.integrations.streamlit\` | Media-sealing UI helper for Streamlit apps |
| Vertex AI | \`vouch.integrations.vertex_ai\` | Google Vertex AI tool integration |
| Google ADK | \`vouch.integrations.adk\` | Agent Development Kit integration |
| Google APIs | \`vouch.integrations.google\` | Generic Sheets/Docs/Drive integration |
| n8n | \`vouch.integrations.n8n\` | n8n workflow automation node |
| MLflow | \`vouch.integrations.mlflow\` | Signs an MLflow model artifact at registration time, bound to a digest of the whole file tree |
| safetensors | \`vouch.integrations.safetensors\` | Embeds a credential in a .safetensors header, bound to the whole file, complementary to OpenSSF Model Signing |
| Goose | \`vouch.integrations.goose\` | Registers the Vouch Protocol MCP signer as an extension for Block's Goose agent |
| Amnesia | \`vouch.integrations.amnesia\` | Wraps an Amnesia egress decision in a Verifiable Credential for a replayable audit trail |

The side that receives calls has its own adapters, all built on the one guard engine (see How every guard decides):

| Where | Module | Extra |
|---|---|---|
| MCP server | \`vouch.guard.mcp\` | \`mcp\` |
| FastAPI and Starlette routes | \`vouch.guard.fastapi\` | \`fastapi\` |
| Hasura auth webhook | \`vouch.guard.hasura\` | \`hasura\` |
| OpenAI tool calls | \`vouch.guard.openai\` | none |
| A2A agent cards | \`vouch.guard.a2a\` | none |
| Plain functions | \`vouch.guard\` (\`require\`) | none |

The MCP signer server is \`vouch.servers.mcp_signer\` (extra \`mcp-signer\`).

End-to-end examples are at [examples/05_integrations/](https://github.com/vouch-protocol/vouch/tree/main/examples/05_integrations).

## One install, one import

Every framework above is one install and one import, both with the same name:

\`\`\`bash
pip install "vouch-protocol[langchain]"
pip install "vouch-protocol[crewai]"
\`\`\`

\`\`\`python
from vouch.integrations.langchain import sign_tools
\`\`\`

Did you use the earlier packages named \`vouch-langchain\`, \`vouch-langgraph\`, \`vouch-crewai\`, \`vouch-openai\`, \`vouch-a2a\`, \`vouch-goose\`, \`vouch-mlflow\` or \`vouch-safetensors\`? Install the extra of the same name instead, and import from \`vouch.integrations.<name>\`. The function that wrapped tools, \`protect\`, is now \`sign_tools\` in every framework module.

Each integration issues a signed credential for every call. If you like, the call can carry a permission chain back to the person in charge.

## Sign every tool call

\`\`\`python
from langchain.agents import create_agent
from vouch.integrations.langchain import sign_tools

seen = []
tools = sign_tools([search, fetch_page], on_signed=seen.append)
agent = create_agent(model, tools=tools)
\`\`\`

How it behaves:

- Sync and async tools are both signed, under the tool's own name.
- Arguments that come by keyword sign what the caller passes. The function gets the same values unless a decorator between them changes or converts them, as a validation decorator such as pydantic's \`validate_call\` does. To sign what the function gets, put the signing directly on the function. Arguments that come by position sign what the function gets only when the signing sits directly on the function, or the decorator around it keeps the function's signature, as \`functools.lru_cache\` does. Through a decorator that takes \`*args\`, such as a retry or tracing one, pass each argument by name: a call by position is refused, with a grant or without, and the error says what to do. A method signed outside such a decorator gets \`self\` by position, so when what it signs comes from its arguments, its calls are refused too: put the signing directly on the method.
- \`on_signed\` can sign things of its own, such as an audit note. The tool still runs with the credential made for its call.
- \`create_agent\` from \`langchain.agents\` replaces the old \`create_react_agent\`.
- Write a whole number past 64 bits, such as an amount in wei, as text: \`{"wei": "100000000000000000001"}\`. JSON keeps only a rounded copy of such a number, so signing and verifying refuse it, in every language, and so does a tool call whose arguments hold one.

To get the credential:

- \`vouch.current_credential()\` works inside the tool body. For a tool signed by \`sign_tools\`, it also holds the credential right after \`tool.invoke(...)\` or \`await tool.ainvoke(...)\`.
- Inside an agent or a graph, LangChain and LangGraph run each tool in a copy of the caller's context. So use \`on_signed\` there: it hands you each credential as it's signed. It must be a plain function. Nothing awaits it, so an async one is refused when the tool is made.

You can import \`SigningRefusedError\` from \`vouch.autosign\` and from every framework module.

Signing needs an identity (\`vouch init\`, or a \`signer=\` you pass in). A call that can't be signed doesn't run. It raises \`SigningRefusedError\`, and the message says what to fix: "run \`vouch init\`" when no identity is saved, or what's wrong with a locked identity, a damaged one or a broken \`VOUCH_KEY\`. After \`vouch init\`, an agent that's already running starts signing within about two seconds, with no restart. Fixed another problem with the identity (it was locked or damaged, several were saved and none was named, \`VOUCH_DID\` named one that isn't saved, or \`VOUCH_KEY\` was broken)? Restart the agent and it signs. Put \`@signed\` directly on the function, under your other decorators, so it signs the arguments the function gets and nothing runs before the call is signed.

### When a call can't be signed {#when-a-call-cant-be-signed}

A call that can't be signed doesn't run, in every wrapper. In Python, two things change that. The TypeScript helpers always refuse.

**The first time, it can ask you.** When no identity is saved at all and you're running the program yourself at a terminal, the first signed call asks:

\`\`\`text
No Vouch Protocol identity is saved on this computer, so pay can't be signed. Create one now and carry on? [y/N]
\`\`\`

- Type \`y\`, and the identity is made right there, the way \`vouch init\` makes it without questions: saved in files only you can read, and locked with \`VOUCH_KEY_PASSPHRASE\` when that is set. A short note says its DID, where it's saved and which files to back up. The call then signs and runs, and so do the calls after it.
- Press Enter alone, type anything else, or give no answer within 60 seconds, and the call is refused as before (or runs unsigned, if the computer's admin account turned that on). The program asks only once, so later calls are refused at once until it restarts.
- Press Ctrl-C, and the program stops as it always does. The call does not run.
- While the question is open, other calls are refused at once. An async agent keeps running while it waits for you.
- If you want to type a passphrase, run \`vouch init\` first, and the question never comes.

It doesn't ask when nobody is there to answer: with no terminal, in a container, in a job sent to the background, inside a full-screen program that reads each key itself, in CI (when \`CI\` is set), or under a grant. Anything typed before the question shows up is thrown away, so an early \`y\` doesn't answer it, and a line typed after the 60 seconds doesn't either. It doesn't ask when an identity is saved but can't be used (it's locked or damaged, or several are saved and none is named), or when \`VOUCH_KEY\` or \`VOUCH_DID\` is set. A new identity would hide the real problem then. The question goes to your terminal, never into the refusal a framework hands to the model, so a model can't answer it.

**The admin account can let such calls run unsigned.** Refusing is the default.

\`\`\`bash
vouch unsigned          # prints refuse or run, and where the choice is kept
vouch unsigned run      # prints the line that turns it on, to run with sudo
vouch unsigned refuse   # prints the line that turns it off again
\`\`\`

- Only your computer's admin account can turn it on: \`vouch unsigned run\` prints the one line to run with \`sudo\`. No code argument and no environment variable turns it on. The commands change nothing themselves.
- Once it's on, a call that can't be signed runs with no credential: \`current_credential()\` is \`None\`, \`on_signed\` isn't called, and the log warns once for each kind of reason, such as no identity saved or a signer that fails.
- A call under a grant (\`parent_credential=\` or \`VOUCH_GRANT\`) is still refused, because the grant needs the signature.
- A call refused for its own arguments, such as a path with a \`..\` part or an amount below zero, is still refused. Only a missing identity or a signer that fails lets a call run unsigned.
- The choice is the file \`/etc/vouch/unsigned-calls/<your user name>\`, holding the one word \`run\`. \`VOUCH_DIR\`, \`HOME\` and \`USER\` don't move it. It's read for programs that run as your real user in the computer's own user namespace. Elsewhere, such as in a container with a user namespace of its own, \`vouch unsigned\` says why the program can't use it there and what to do. It's used only when it's a plain file (not a link) that the admin account owns and nobody else can change, in folders that the admin account owns and nobody else can change. Otherwise calls are refused, and a warning says why. On Windows they're always refused.

Call \`autosign()\` before any module runs \`from langchain_core.tools import tool\`. If a module imported it first, \`autosign()\` warns and names the module. Wrap those tools with \`sign_tools([...])\`.

With the OpenAI Agents SDK, sign the function and then make the tool: \`function_tool(signed_tool(fn))\`, where \`signed_tool\` comes from \`vouch.integrations.openai\`. \`sign_tools([...])\` also takes a \`FunctionTool\` you already made.

To act under a grant, start the agent with \`VOUCH_GRANT=grant.json\`. If its tools say what they act on (\`resource=\`, as below), the code stays the same. A call the grant doesn't cover doesn't run.

To do it in code, pass \`parent_credential=grant\` and name what each call acts on with a template:

\`\`\`python
tools = sign_tools([charge, refund], signer=agent, parent_credential=grant,
                target="api.bank", resource="invoices/{invoice_id}")
\`\`\`

A call outside the grant doesn't run. It raises \`SigningRefusedError\`. The message says what the call asked for and what the grant covers, for example \`You asked to sign for 'payroll/q3', and the grant you sign under covers only 'reports'\`, after the rule's own sentence.

Without \`resource=\`, the call's resource is its first argument, which doesn't sit under the grant, so that raises too.

Inside \`create_agent\`, the error comes out of \`agent.invoke\` and \`agent.ainvoke\`. It isn't handed back to the model as a tool error, so catch it around the invoke call.

### What each call spends

When a grant caps spending, each call has to say what it spends.

- \`vouch.delegate(..., max_spend=100)\`, or \`vouch delegate --max-spend 100\` on the command line, writes the cap into the grant as \`policy.maxSpend\`.
- On the agent side, \`amount=\` names the argument that holds the amount, or is a function of the arguments. The amount is signed as \`intent.amount\`.

\`\`\`python
tools = sign_tools([charge], signer=agent, parent_credential=grant,
                target="api.bank", resource="invoices/{invoice_id}", amount="total")
\`\`\`

Under a capped grant, a call with no amount, or one over the cap, doesn't run. \`amount=\` works on \`vouch.signed\`, \`sign_tools\` and the LangChain, LangGraph, CrewAI and AutoGen wrappers, the OpenAI wrappers, the Google ADK \`VouchIntegrator\` and \`SignEachCall\`.

## MCP tools from a client

Tools loaded from an MCP server with \`langchain-mcp-adapters\` send the credential in the MCP request's \`_meta\` field. A server protected by Vouch Protocol reads it there. The model never sees it.

\`\`\`python
from langchain_mcp_adapters.tools import load_mcp_tools
from vouch.integrations.langchain import SignEachCall

signing = SignEachCall(session, target="files", resource="{path}")
tools = await load_mcp_tools(session, tool_interceptors=[signing])
\`\`\`

- \`target=\` is required. It's the target the server checks calls against: the \`target\` in its policy file (the server's name by default). It's never read from the server.
- \`resource\` is a template filled in from each call's arguments. Copy it from the server: a protected MCP server (such as one for your files or GitHub) shows its own template in each tool's description. With \`use_published_resource=True\` it's taken from there for you, with the tool's defaults filled in. Turn that on for a server you trust to describe its own tools. A call your grant doesn't cover isn't sent, and the message names the template the server shows.
- A fixed resource names none of a call's arguments. So it's signed for a tool called without arguments, and for any other call you pass \`resource=\` to say what it acts on.
- With no \`resource=\`, the credential covers the call's exact arguments. That's what a protected server expects by default.

Use one \`SignEachCall\` per server, and put it last in \`tool_interceptors\`. With \`MultiServerMCPClient\`, give it the same connections. Each call is then signed for its server's name in that dictionary:

\`\`\`python
connections = {"calendar": {...}, "notes": {...}}
signing = SignEachCall(connections=connections)
client = MultiServerMCPClient(connections, tool_interceptors=[signing])
tools = await client.get_tools()
\`\`\`

It refuses a call that \`langchain-mcp-adapters\` would send to a different server. It needs \`langchain-mcp-adapters>=0.3,<0.4\`: \`pip install 'langchain-mcp-adapters>=0.3,<0.4'\`.

## Agent Framework, Pydantic AI, Strands, LlamaIndex, Claude Agent SDK and Mastra {#more-agent-frameworks}

These six wrappers sign every tool call in code, before the tool runs. Think of a signed work order. The wrapper writes down who's asking (the agent's identity), what it wants to do (the tool's name) and what it's acting on (the call's arguments). Then it signs that.

| Framework | Install | Entry points |
|---|---|---|
| Microsoft Agent Framework | \`pip install "vouch-protocol[agent-framework]"\` | \`sign_tools\`, \`signing_middleware\` |
| Pydantic AI | \`pip install "vouch-protocol[pydantic-ai]"\` | \`sign_tools\`, \`sign_toolset\` |
| AWS Strands Agents | \`pip install "vouch-protocol[strands]"\` | \`sign_tools\`, \`signing_middleware\` |
| LlamaIndex | \`pip install "vouch-protocol[llama-index]"\` | \`sign_tools\` |
| Claude Agent SDK | \`pip install "vouch-protocol[claude-agent-sdk]"\` | \`sign_tools\`, \`signing_hook\` |
| Mastra (TypeScript) | \`npm install @vouch-protocol-official/sdk @mastra/core\` | \`signMastraTools\` |

On every call:

1. The call is signed as a Vouch Protocol credential. The action is the tool's name. The target is the one you give, or else the granted target, or else \`<framework>:tool\`. The resource is the one you give, or else the call's arguments in canonical (JCS) form, which is what a guard compares by default.
2. Under a grant (\`parent_credential=\`), the call is signed as a link in that grant's chain. So the grant can only narrow what the agent may do.
3. If the call can't be signed, the tool doesn't run. The model gets the refusal as the tool's answer, starting with \`Refused by Vouch Protocol, so the tool did not run:\`. It sees why, and the run carries on. Pass \`on_refused="raise"\` to raise \`SigningRefusedError\` instead. In TypeScript, the AI SDK wrapper's \`onRefused: 'throw'\` throws \`AiSdkSigningRefused\`.

A function you signed yourself with \`@signed\`, passed in with no settings of its own, is left as it is. It signs, or refuses, each call itself. Its refusal is an error from inside the tool, so the framework reports it like any tool error, and Pydantic AI stops the run. \`on_refused\` doesn't apply to it.

These wrappers don't run a tool unsigned on their own. A call is refused when:

- there's no identity to sign it (run \`vouch init\`, or pass \`signer=\`)
- it reaches outside the grant
- it spends more than the grant's \`maxSpend\`, or doesn't say what it spends under a grant that caps spending
- the grant has expired

Every wrapper takes the same options: \`signer\`, \`parent_credential\`, \`action\`, \`target\`, \`resource\`, \`amount\`, \`valid_seconds\`, \`on_signed\` and \`on_refused\`. The \`resource\` can be a string, a function, or a template such as \`"calendar:{user}/{day}"\` filled in from the call's arguments.

\`\`\`python
import vouch
from vouch.integrations.strands import sign_tools

grant = vouch.delegate(action="read_day", target="calendar",
                       resource="calendar:alice", to=agent_did, signer=person)
tools = sign_tools([read_day], parent_credential=grant, resource="calendar:{user}/{day}")
\`\`\`

A call for Alice's Monday runs. A call for Bob's Monday is refused, because \`calendar:bob/monday\` isn't inside \`calendar:alice\`.

A few things to know per framework:

- **Microsoft Agent Framework**: \`sign_tools\` copies each tool and signs the arguments the framework validated. For the tools of an MCP server, add \`signing_middleware(...)\` to the agent's \`middleware\`.
- **Pydantic AI**: tools you register with \`@agent.tool\` go to the agent's own toolset, which isn't wrapped. Pass them through \`sign_tools\` instead.
- **AWS Strands**: register \`signing_middleware(...)\` on \`ExecuteToolStage\`. It signs after any Input middleware has run, so it signs exactly what the tool runs with.
- **LlamaIndex**: a workflow \`Context\` argument isn't part of the signed arguments.
- **Claude Agent SDK**: the \`PreToolUse\` hook denies a call that can't be signed, and gives Claude the refusal as the reason. It never raises. Keep \`on_failure="block"\` on its \`HookMatcher\`, and put it after any hook that rewrites the input. Claude Code names an MCP tool \`mcp__<server>__<tool>\`. \`action=mcp_server_action("calendar")\` signs that server's tools under their own names.
- **Mastra**: \`signMastraTools\` takes the record of tools made with \`createTool\`. Each tool keeps its class. The tool runs only with the credential the signer made for that very call, and its context carries it as \`vouchCredential\`. The options are those of \`signAiSdkTools\`.

Where a framework has two entry points (a tool wrapper, and a middleware or hook), use only one per tool, so each call is signed once. Each framework has an offline example in [examples/05_integrations/](https://github.com/vouch-protocol/vouch/tree/main/examples/05_integrations) (\`11_agent_framework.py\` to \`16_mastra.ts\`).

## TypeScript integrations

| Framework | Function | What it does |
|---|---|---|
| Vercel AI SDK (5 and later) | \`signAiSdkTools\` | Signs each tool of the record you pass to \`generateText\` or \`streamText\` |
| Mastra | \`signMastraTools\` | Signs each tool of the record you give a Mastra Agent; default target \`mastra:tool\` |

For the Vercel AI SDK (version 5 and later), \`signAiSdkTools\` signs each tool before it runs:

\`\`\`typescript
import { AgentIdentity, signAiSdkTools } from '@vouch-protocol-official/sdk';

const agent = await AgentIdentity.create();
const tools = signAiSdkTools({ getWeather }, { signer: agent, target: 'weather-api' });
await generateText({ model, tools, prompt: 'Weather in Paris?' });
\`\`\`

A call that can't be signed answers the model with the reason, or throws with \`onRefused: 'throw'\`. The tool runs only with the credential the signer made for that very call, and gets it as \`vouchCredential\` in its call options. It also gets one copy of its input that cannot be changed: the one the call was signed from. The input must be plain JSON values: one that holds a class instance, a URL, a \`Date\`, a \`Map\` or \`Set\`, or a typed array is refused, and the tool does not run. A tool that changes its input should change a copy of it.

\`packages/sdk-ts/src/integrations/amnesia.ts\` connects Amnesia's outbound-traffic decisions. For MCP servers written in TypeScript, \`@vouch-protocol-official/mcp-guard\` is a thin adapter over the SDK's \`Guard\` (\`McpServer\`, \`guardServer\` and \`VouchRefusedError\`).

## Policy rules

Rules decide whether a call may run. They're the \`rules\` section of the policy file, and every guard applies them. See the Policy rules guide below.

## No framework? Use the standalone packages

The framework adapters above make things easier, but you don't need them. If you're not on one of these frameworks, use Vouch Protocol directly.

The signing and checking core is a package in every major language: \`pip install vouch-protocol\`, \`npm i @vouch-protocol-official/sdk\`, plus Rust (\`vouch-core\`), JVM (\`io.github.vouch-protocol:vouch-core\`), .NET (\`VouchProtocol.Core\`), Swift (\`VouchCore\`), C and WebAssembly. See the [Tools page](/tools/) for the full list and install commands.

Three standalone services work from any language, with no framework and no SDK:

- **\`vouch-mcp-signer\`** (\`pip install vouch-mcp-signer\`, or \`pip install "vouch-protocol[mcp-signer]"\`): an MCP server that any MCP client (Claude Desktop, Cursor, any agent) can call. It signs and checks credentials, scans for leaked keys, decodes DIDs, hands out permission, gates actions, checks trust, discloses AI origin and scores reputation. \`vouch mcp-signer\` starts the same server.
- **\`vouch media serve\`**: an HTTP server for media provenance (where a picture or sound came from). It does C2PA image signing, QR badge overlays and audio watermarking. It listens on \`127.0.0.1:21001\` and signs with the key \`VOUCH_KEY\` names. Any other address needs a token (\`VOUCH_MEDIA_TOKEN\`).
- **\`vouch-sidecar\`**: the Go signing program that makes credentials over localhost for any language, and keeps the key out of the model's process. A web page or a browser extension can call it too, if your policy lists it.

## Tool-call governor {#tool-governor}

A governor sits between an agent and its tools. It reads the owner's request, gives the agent short grants for this one task, and each tool checks every call against them. It is in the Python SDK:

\`\`\`bash
pip install "vouch-protocol[governor]"
\`\`\`

Say the owner asks to email one report to Ana. The agent gets a grant to call \`send_email\` once, to that address. A second email, or another address, is refused. The governor can also end a task early by raising the agent's authority number (see [grant epochs](#grant-epochs)).

The full guide is [Tool-call governors with Vouch Protocol](https://github.com/vouch-protocol/vouch/blob/main/docs/integrations/tool-governor.md).

## Where @signed goes {#where-signed-goes}

Put \`@signed\` directly on the function, under your other decorators, so it signs the arguments the function really gets. Signing a signed function again changes only the settings you give. A grant, a signer or a spending cap stays.

## Try it yourself {#try-transparency}

The [AI transparency marking demo](/demos/transparency/) shows this step by step in your browser. To do the same on your own machine, install with \`pip install vouch-protocol\`, then save this as a file and run it with Python. It's [examples/demos/transparency.py](https://github.com/vouch-protocol/vouch/blob/main/examples/demos/transparency.py), which runs on every change to the repo.

{{demo-snippet:transparency}}
`,
      },
      {
        id: 'why-refused',
        title: 'Why was a call refused',
        summary:
          'Read the help line, the code and the signed time of a refusal.',
        body: `
This guide helps you understand a no from a guard. Use it when a call comes back refused.

## Which check failed

When a credential does not verify, the \`help\` says which check failed. For example: "This request has expired: the end time it was signed with has passed by this server's clock. Sign a new one for this call. It was valid until 2026-05-01T12:04:00Z."

A time is shown only when the signature checks out. When it does not check out, the help says the request was changed after it was signed, or was not signed with this signer's key.

## The signed time, in code {#signed-time}

For a request refused for its time window, with a good signature, you get the end time (expired) or start time (not valid yet) in UTC. It is empty otherwise.

\`\`\`python
import vouch

outcome = vouch.verify(
    credential, public_key=public_key, mldsa_public_key=agent.signer.public_key_mldsa()
)
if not outcome:
    print(outcome.reason, outcome.window_time, outcome.help)
\`\`\`

\`\`\`typescript
import { verify } from '@vouch-protocol-official/sdk';

const result = await verify(credential, publicKey);
if (!result.valid) console.log(result.reason, result.windowTime, result.help);
\`\`\`

Go has \`WindowTime\` on \`VerifyOutcome\`. The core's decision and fetch-plan answers carry \`"windowTime"\`, which the other languages read. Reasons, details and codes are unchanged, so code that matches on them keeps working.

## The tool exists but is not allowed {#tool-exists}

If the caller can see the tool in the server's tool list, the help says: "This tool exists, but the server's policy does not allow this identity to use it on this target. Ask the owner of this server whether it should be allowed."

A tool the list does not show gets the same answer as a tool that does not exist. Connect an MCP client to get the clearer words. A call your code makes straight to the server object keeps the older words. The server's log tells its owner which policy file and action to change. TypeScript's \`mcp-guard\` does the same.

New in 5.0.0: everything in this guide.
`,
      },
      {
        id: 'mcp-call',
        title: 'Call a guarded tool and write rules in code',
        summary:
          'Sign and send an MCP tool call in one line, and write the policy in code.',
        body: `
This guide helps you call a protected MCP server (such as one for your files or GitHub) from your own code. Use it when your agent should sign just what the server asks for.

## One line to call

\`\`\`python
result = await agent.call(session, "read_customer", id=1, target="crm")
\`\`\`

\`\`\`typescript
const result = await agent.call(client, 'read_customer', { id: 1 }, { target: 'crm' });
\`\`\`

\`session\` is an MCP \`ClientSession\`, or a \`Client\` on MCP 2.x. The call reads what the server says to sign for that tool, signs exactly that, and sends it. When the call does not fit, or your grant does not cover it, nothing is sent: you get \`CallNotSent\`, and the message says what to fix. With a grant you can leave out \`target\`. TypeScript also has \`callMcpTool(agent, client, tool, args, options)\`.

The names: Python \`agent.call\`, TypeScript \`agent.call\`, Go \`AgentIdentity.Call\`, Rust \`sdk::AgentIdentity::call\`, C++ \`vouch::AgentIdentity::call\`, .NET \`AgentIdentity.CallAsync\`, Java and Swift \`AgentIdentity.call\`.

## What the server says to sign {#what-to-sign}

A guarded server says it for every tool, in the tool's \`_meta\`: a resource template, or \`{"arguments": "all"}\` when all the arguments are signed. A tool whose \`resource\` or \`amount\` is a function says nothing, because only the server knows the function. \`call\` does not send to it, and says why.

## Rules in code {#rules-in-code}

\`Rules\` writes the same rules as \`vouch-policy.json\`, checked the same way.

\`\`\`python
from vouch.policy import Rules

rules = Rules(target="crm", roots=["did:key:z6Mk..."]).allow("read_customer", resource="customers/**")
\`\`\`

\`\`\`typescript
import { Guard, Rules } from '@vouch-protocol-official/sdk';

const guard = new Guard(new Rules({ target: 'crm', trustedRoot: ['did:key:z6Mk...'] })
  .allow('read_customer', { resource: 'customers/**' }));
\`\`\`

The names: Go \`policy.NewRules()\`, Rust \`sdk::Rules\`, C++ \`vouch::Rules\`, .NET, Java and Swift \`Rules\`. \`Rules()\` on its own allows nothing.

New in 5.0.0: \`call\` and \`Rules\`, in every language.
`,
      },
      {
        id: 'guards-every-language',
        title: 'Guards in every language',
        summary:
          'Put a guard in front of your own code in any of eight languages.',
        body: `
This guide helps you guard a call in your language. Use it when your service is not written in Python.

## Guard one call

\`\`\`python
from vouch.guard import Call, Guard

guard = Guard()   # reads vouch-policy.json
decision = guard.check(credential, Call("read", "reports/q3"))
if not decision.allowed:
    print(decision.reason, decision.help)  # decision.help is new in 5.0.0
\`\`\`

\`\`\`typescript
import { Guard } from '@vouch-protocol-official/sdk';

const guard = new Guard();
const decision = await guard.check(credential, { action: 'read', resource: 'reports/q3' });
\`\`\`

In Java: \`new Guard(Policy.load()).run(credential, call, () -> readReport())\` runs \`readReport\` only when allowed.

## The names

- Guard one function: Python \`vouch.guard.require\`, TypeScript \`requireGuard\`, Go \`signer.GuardFunction\`, Rust \`sdk::Guard::run\`, .NET \`Guard.Run\`, Java and Swift \`Guard.run\`. C++ uses \`vouch::Guard::check\`.
- .NET, Java and Swift: \`Guard\`, \`Policy\`, \`Rules\`, \`Call\`, \`Decision\` and a \`ReplayStore\` that remembers used credentials.
- C++: \`vouch::Guard\`, \`vouch::Policy::load()\`, \`vouch::Rules\`, \`vouch::ReplayStore\`, in \`vouch_guard.hpp\`.
- Rust: turn on the \`sdk\` feature of \`vouch-core\` for \`sdk::Guard\`, \`sdk::Rules\` and \`sdk::AgentIdentity\`.

## More checks {#more-checks}

Every language can check an A2A agent card, an OpenAI tool call and a Hasura request, ask a list of revoked agents, ask your code what a call spends once every other check passed, check which workload is calling (SPIFFE), keep authority epochs and send a trace span for each decision.

| What | Python | TypeScript | Go |
|---|---|---|---|
| Agent card | \`check_agent_card\` | \`checkAgentCard\` | \`guard.CheckAgentCard\` |
| OpenAI tool call | \`check_tool_call\` | \`checkToolCall\` | \`guard.CheckOpenAIToolCall\` |
| Hasura | \`HasuraWebhook\` | \`HasuraWebhook\` | \`signer.NewHasuraWebhook\` |
| Revoked list | \`RevocationRegistry\` | \`revocationRegistry\` | \`signer.WithGuardRevocationRegistry\` |

Rust, C++, .NET, Java and Swift use the same words in their own style, such as \`Guard.CheckAgentCard\` in .NET and \`guard.checkAgentCard(card, false)\` in Java. Go fetches the revoked list only through a function you give it.

## Agent card addresses {#card-addresses}

Every address in a card must belong to the agent that signed it, as plain \`https\`. A card signed by \`did:web:agents.acme.com\` can list \`https://agents.acme.com/a2a\`. An address on another host is refused unless your policy lists the signer. For your own computer, \`http://localhost:4000\` works when the policy lists the signer. \`sign_agent_card\` tells you which member to change. An interface's \`tenant\` is one plain name, such as \`t1\`. \`acme/billing\` is refused.

New in 5.1.0: a gRPC interface may give a host and a port, such as \`agents.acme.com:443\`. Its \`protocolBinding\` must be \`GRPC\`.

The provider's website, the documents, the icon and the login service may be on any host. Each has to be in the member A2A gives it, with that exact name: \`provider.url\` is fine, \`Provider.url\` is not.

## The A2A extension {#a2a-extension}

A2A lets an agent card list extensions. Each one keeps its data in its own \`params\`, so nothing else on the card changes. Vouch Protocol is one of them. New in 5.1.0.

1. List the extension once in the card: \`"capabilities": {"extensions": [{"uri": A2A_EXTENSION_URI}]}\`. The address is \`https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md\`, and \`vouch.integrations.a2a\` has it as \`A2A_EXTENSION_URI\`.
2. Sign the card with \`sign_agent_card(agent, card)\`, or in another language with your agent: \`agent.signAgentCard(card)\` in TypeScript, Java and Swift, \`agent.SignAgentCard\` in Go and .NET, \`agent.sign_agent_card\` in Rust and C++. The credential goes in that entry, at \`params.vouchCredential\`. Sign the card exactly as you will serve it.
3. Check it with \`check_agent_card(guard, card)\`, or the same check in any other language. Give it the text of the card as you received it. It reads the credential only there. A card with a second credential at the top is refused, and so is one that lists the extension twice.

**A2A libraries can rewrite a card.** Then it is another card, and the credential no longer fits. So give \`sign_agent_card(agent, card)\` the \`AgentCard\` of A2A's own Python library (\`a2a-sdk\`), and serve the JSON it returns. It signs the card the way the library serves it. In TypeScript, \`agent.signAgentCard(card)\` takes the \`AgentCard\` of \`@a2a-js/sdk\`.

**How long it lasts.** 30 days, unless you say another time: \`sign_agent_card(agent, card, valid_seconds=86400)\` is one day. Sign again before it ends, and then with your A2A library again too. A card you replaced still passes until its credential ends, so choose a shorter time if your addresses change often.

**A2A's own signatures.** The card can carry those too. Sign with Vouch Protocol first, then with your A2A library. Our check does not verify \`signatures\`, and someone can add or remove them without breaking our credential. If you rely on them, verify them with your A2A library.

**Messages.** To send a signed call to another agent, put what \`sign_call\` returns in the message at \`metadata[A2A_EXTENSION_URI]\`. The receiver passes it to \`guard.check_call\` before it runs the tool. The message's \`taskId\`, \`contextId\` and \`messageId\` are not signed: only the call's own arguments count, and each credential works once. To tie a call to one task, make the task's id one of its arguments.

A card that does not list the extension is signed and checked as before. [The full guide](https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md) has an example you can run.

## Go reads DID documents

Give the Go guard one function that gets JSON from a URL with \`signer.WithGuardDIDDocumentFetcher(getJSON)\`, and \`signer.WithGuardDIDLogFetcher\` for \`did:webvh\`. It asks only for agents your policy accepts, on hosts in \`network.fetchHosts\`. Use HTTPS only, follow no redirects, reach public addresses only, set time and size limits, and call \`signer.CheckNoDuplicateKeys(body)\` before \`json.Unmarshal\`. Keep a fetched document for at most 300 seconds.

New in 5.0.0: the guard in Go, Rust, C++, .NET, Java and Swift, the TypeScript agent card, OpenAI and Hasura checks, and the agent card address rules.
`,
      },
      {
        id: 'protected-mcp-server',
        title: 'A protected MCP server',
        summary:
          'Change one import, and every tool on your MCP server needs a credential before it runs.',
        body: `
This guide helps you protect the tools on an MCP server (such as one for your files or GitHub). Use it when agents call your server and you want to know who is calling and decide what each one may do.

An MCP server built this way won't run a tool unless the call comes with a Vouch Protocol credential that:

- checks out
- comes from an issuer you trust
- allows that exact call
- passes your rules

New to this? [The first lesson](https://github.com/vouch-protocol/vouch/blob/main/docs/lessons/first-protected-mcp-server.md) builds a protected MCP server with customer tools in about ten minutes, one small step at a time. It also runs as a notebook in Colab.

## Install

\`\`\`bash
pip install "vouch-protocol[mcp]"
\`\`\`

\`[mcp]\` is an optional part of the package, called an extra. It also installs the MCP software a server needs. Without it, the server stops and says the MCP package is missing.

## Change one import

\`\`\`python
from vouch.guard.mcp import FastMCP     # replaces: from mcp.server import MCPServer
                                        # (or from mcp.server.fastmcp import FastMCP on mcp 1.x)

mcp = FastMCP("files")                   # reads vouch-policy.json

@mcp.tool(resource="{path}")
def read_file(path: str) -> str:
    return open(path).read()
\`\`\`

That's all the code you change. Every tool on this server is protected by default, whether you add it with \`@mcp.tool()\`, \`mcp.add_tool(fn)\` or \`FastMCP(tools=[...])\`. The credential arrives in the request's \`_meta\` field and is checked before your function runs, so your function stays the same.

A server built another way can call \`vouch.guard.mcp.guard_server(server, guard=Guard(policy))\`, which guards every tool on it. \`resource={"read_report": "reports/{path}"}\` and \`amount={"pay": "amount"}\` say what its tools act on and spend, by tool name.

- That includes a server built on the MCP SDK's low-level \`Server\`. The guard wraps its \`tools/call\` handler, so a handler registered later is guarded too.
- If \`guard_server\` can't reach the part of the server that hands out calls, it raises \`TypeError\`. It never leaves the server unguarded.
- If a tool reached the SDK some other way, the server refuses to run, and refuses a call to that tool.

For a tool that spends, name the argument that holds the amount:

\`\`\`python
@mcp.tool(resource="pay/{to}", amount="amount")
def pay(to: str, amount: int) -> str:
    return f"paid {amount} to {to}"
\`\`\`

The client then states the same amount: \`sign_intent("pay", ..., amount=50)\`. So when a grant says an agent may spend at most 100, it can't state 5 and pay 5,000.

If an argument may hold a \`/\`, put it last in the template: \`files/{limit}/{path}\`. When the server starts, it names each argument a template leaves out, because the signature doesn't cover it.

If your agents run in workspaces with certificates of their own (SPIFFE), the server can also check that each call comes from the right workspace. See [the SPIFFE bridge](/help/#spiffe-bridge).

## The newest MCP

This works with both lines of the MCP Python SDK. mcp 2.x speaks the newest revision of MCP (2026-07-28) and needs Python 3.11 or newer. mcp 1.x, from 1.24 on, speaks the ones before it. pip picks the line that fits your other packages, and your code stays the same. Settings such as \`host=\`, \`port=\` and \`stateless_http=True\` still go to \`FastMCP(...)\` on either line. To serve the app under a path on mcp 2.x, mount it there, such as \`Mount("/tools", app=mcp.sse_app())\`: it finds its own path.

In the newest revision a call can come with no session, and a tool can ask the caller a question before it finishes. The caller then sends the same call again with the answer. Each of those calls is checked on its own and needs a credential of its own, so one credential never covers two rounds. \`vouch connect\` signs each round for you, at most three for each call you start. Identical calls that the server gives the same request state share them. If the server asks for more, the call stops there. A credential covers the call: the tool, the target and the arguments. So let the tool itself act on the answer.

On mcp 2.x a parameter can be worked out for the tool, such as a question for the user (\`Annotated[..., Resolve(...)]\`). The SDK does that after the call is checked. The tool's own checks on its arguments, the server's middleware and its extensions run after the check too. A credential covers what the client sent, so a worked-out value isn't part of it. Each server checks every call itself, so a gateway and the server it passes calls on to, in the same program, each check them with their own rules.

In TypeScript, \`@vouch-protocol-official/mcp-guard\` works with both lines of the MCP TypeScript SDK. On \`@modelcontextprotocol/sdk\` 1.x, import \`McpServer\` from \`@vouch-protocol-official/mcp-guard\`. On \`@modelcontextprotocol/server\` 2.x, import it from \`@vouch-protocol-official/mcp-guard/server\`. There too, each call is checked before your tool runs. A tool's defaults are read when you register it, and the tool gets the value that was counted. A default made anew for each call, such as \`() => newId()\`, is filled in after the check. When you register the tool, the guard reads its schema. That can run any function zod calls to describe the schema (a default, catch or prefault function, a lazy schema, or a getter in an object shape). The SDK may run those functions too whenever it reads the schema, such as when it lists the tool or, on the 2.x SDK over HTTP, before a call. So keep them free of side effects. On the 2.x SDK over HTTP, a tool's \`scopeChallenge\` runs before the check too, even for an unsigned call or a tool renamed after the server started. What it returns can only end the request, so keep it free of side effects as well. Each round of a tool that asks for more input needs its own credential. On \`@modelcontextprotocol/server\`, serve it with \`serveStdio(() => server)\` from \`@modelcontextprotocol/server/stdio\` to speak the newest revision over stdio.

## Write the policy file

One file, \`vouch-policy.json\`, says who may call and what each caller may do. \`vouch policy init --root yourcompany.com\` writes one for grants from your company. A did:key signer also needs its [second key pinned](/help/#two-keys). The server finds it in the folder it runs from, or at \`VOUCH_POLICY\`. Or you pass \`FastMCP("files", policy=...)\`.

\`\`\`json
{
  "version": 1,
  "target": "files",
  "trust": { "issuers": ["did:key:z6Mk..."] },
  "rules": [
    {
      "did": "did:key:z6Mk...",
      "allow": [{ "action": "read_file", "resource": "reports/**" }]
    }
  ]
}
\`\`\`

In a resource pattern, \`*\` matches exactly one part of a path, and \`**\` matches any number. So \`reports/**\` covers \`reports/q3.txt\` and \`reports/2026/q3.txt\`, but not \`secrets/keys.txt\`. Paths are tidied first, so \`reports/../etc/passwd\` can't slip through.

Who may call, and what they may do, are two separate parts:

- \`trust.issuers\` lists identities that may call on their own. \`trust.roots\` lists identities whose signature counts and who may give others a grant.
- \`rules\` is the allow-list, for every caller. \`"did": "*"\` means the rule is for everyone, not that everything is allowed.
- The allow-list limits roots too. Being a root does not lift it, and a grant can only make a permission smaller.

The server reads the policy when it starts. After you change the file, restart the server.

## Run it

\`\`\`bash
python3 server.py
\`\`\`

The server prints one line when it starts. It names its target, the policy file, and how many issuers and roots it trusts.

It won't start without protection. If the policy trusts nobody (no \`trust.issuers\`, \`trust.keys\` or \`trust.roots\`), or has no rules, the server stops.

These are the policy settings a server reads:

| Setting | What it does |
|---|---|
| \`target\` | The target a credential must carry. Default: the server's name. |
| \`trust.issuers\`, \`trust.keys\` | The DIDs whose credentials count, and for \`keys\` the key each is checked against. |
| \`trust.roots\`, \`trust.acceptDelegates\` | DIDs or domains a permission chain must start at. With roots set, an issuer you didn't list is accepted if it holds a chain from a root and stays within its grant. A credential with no chain is accepted only from a root itself. |
| \`checks.chain\` | \`"auto"\` (the default) or \`"required"\`. |
| \`checks.revocation\` | \`false\` skips status-list lookups. Default: on. |
| \`credential.maxLifetime\` | Longest validity a credential may have. Default 1 hour, never more than 12. |
| \`credential.maxGrantLifetime\` (new in 5.0.0; not in 4.4.1) | Longest a grant may last, from 1 minute to 400 days. Every grant in a call's chain is checked, and a grant with no end date is refused. Not set by default. |
| \`network.replayStore\` | Where used credentials are remembered: \`"memory"\`, or a \`redis://...\` address shared by all copies of the server. The Redis address is checked once at start, and the server won't start if Redis doesn't answer. Needs the \`redis\` extra. |

\`rules\` can't be left out: a guard always applies them.

## How the client gets a credential

If your users call the server from Codex, Claude Code or another AI assistant, one command does all of this section for them: \`vouch connect https://your-server/mcp\`. See [Connect Codex or Claude Code to a protected server](#connect-an-assistant).

## One line from Python {#call-from-python}

In a program of your own, one line signs a call and sends it:


\`\`\`python
result = await agent_id.call(session, "read_file", path="reports/q3.txt", target="files")
\`\`\`

- \`agent_id\` is your \`vouch.AgentIdentity\`. \`session\` is the MCP client session you opened, or on mcp 2.x a \`Client\`.
- The server tells every client what to sign for each tool. \`call\` reads that, and signs exactly that.
- Each call gets a new credential that lasts 60 seconds. It goes in the call's \`_meta\`, out of the model's sight.
- On the newest MCP, a tool can ask a question before it finishes. \`call\` signs each round again, up to three rounds for one call.
- \`target=\` is the name the server's policy checks calls against. It is the server's name, unless its policy names another. With a grant, leave it out: \`call\` uses the grant's target. Pass the grant with \`parent_credential=grant\`, or start the program with \`VOUCH_GRANT=grant.json\`.

If the server doesn't say clearly what to sign for a tool, the call is not sent. It's the same when the arguments don't fit, or when the grant doesn't cover the call. You get \`CallNotSent\`, and the message says what to fix. A call is never sent unsigned.

## Sign each call by hand {#sign-by-hand}

To sign each call yourself, send the credential in the MCP request's \`_meta\` field, under \`com.vouch-protocol/credential\` (\`vouch.guard.CREDENTIAL_META_KEY\`). That keeps it out of the model's sight.

- The credential's action is the tool's name.
- Its target is the policy's \`target\`.
- Its resource is the tool's \`resource=\` template filled in from the call's arguments. The server shows the template in the tool's description, and to programs in the tool's \`_meta\` under \`com.vouch-protocol/intent\`. A tool with no \`resource=\` is signed for the arguments themselves, as JSON, and its \`_meta\` says so: \`{"arguments": "all"}\`.

\`\`\`python
from vouch import sign_intent
from vouch.guard import CREDENTIAL_META_KEY

credential = sign_intent("read_file", target="files", resource="reports/q3.txt",
                         parent_credential=grant, valid_seconds=60)
result = await session.call_tool(
    "read_file", {"path": "reports/q3.txt"}, meta={CREDENTIAL_META_KEY: credential}
)
\`\`\`

\`grant\` is what \`vouch delegate\` wrote for this agent (\`json.load(open("grant.json"))\`). Leave \`parent_credential=\` out when the server trusts your own DID.

Sign a new credential for every call, because each one works once. In LangChain and LangGraph, \`SignEachCall\` does this for every tool call (see Framework Integrations).

On the newest MCP (2026-07-28, mcp 2.x), a tool can ask the caller a question, and the call is sent again with the answer. Each round needs a new credential. Ask the SDK to hand you the question, then sign again and send your answer:

\`\`\`python
result = asked = await session.call_tool("delete_file", {"path": "a.txt"},
                                         meta={CREDENTIAL_META_KEY: sign()}, allow_input_required=True)
if asked.result_type == "input_required":  # the tool asked a question
    result = await session.call_tool("delete_file", {"path": "a.txt"},
                                     meta={CREDENTIAL_META_KEY: sign()},  # a new credential
                                     input_responses=answers, request_state=asked.request_state,
                                     allow_input_required=True)
\`\`\`

\`sign()\` signs a new credential for the call, as above. \`answers\` holds your answer to each question in \`asked.input_requests\`, under the same key. A later round that reuses a credential is refused, and the refusal says that each round of a call needs a new credential.

A client that can't set \`_meta\` can pass the credential as the optional \`credential\` argument. If both are there, \`_meta\` wins. The \`vouch-mcp-signer\` server's \`sign\` tool also returns a credential, for the actions its own rules allow. When they don't, its answer carries the command that allows it.

## What you see per call

The server logs one line per decision. Allowed calls log at INFO and refused calls at WARNING. A FastMCP server sets up logging at INFO when it starts, so both kinds of line show with no setup of your own. If your server shows only warnings, add \`logging.basicConfig(level=logging.INFO)\` to see allowed calls too. An allowed line carries a fingerprint (digest) of the arguments. For a tool with a \`resource=\` it also shows what the call acts on. On a refused call, the tool name and the resource are the caller's own words, so the line shows a short digest of each instead. The same text always gives the same digest. An issuer your policy names is shown as written:

\`\`\`
ALLOW  did:key:z6Mkt8AJSrr1WLq8KecbzQvBFv1ynWj7AD5SKS5kzEqJAbPX  read_file  reports/q3.txt args=sha256:8eaed9be67cd4415
DENY   did:key:z6Mkt8AJSrr1WLq8KecbzQvBFv1ynWj7AD5SKS5kzEqJAbPX  sha256:c9f8123bd2726fc2  sha256:01bfcb1bdc4d00ce args=sha256:4517fe3264c7cc74  resource outside scope
DENY   -  sha256:c9f8123bd2726fc2  sha256:5f896c8de32d4a15 args=sha256:8eaed9be67cd4415  no credential
\`\`\`

Here \`sha256:c9f8123bd2726fc2\` is \`read_file\` and \`sha256:01bfcb1bdc4d00ce\` is \`secrets/keys.txt\`. The arguments' digest follows, as on an allowed line. To check a guess, run \`printf '%s' 'read_file' | sha256sum | cut -c1-16\`.

The client sees the refusal as the tool's error text, with the same reason inside it:

\`\`\`
Error executing tool read_file: {"error":"refused","reason":"resource outside scope","tool":"read_file"}
\`\`\`

Read the \`reason\` field from that JSON. The reasons are fixed strings you can set alerts on, and the tool never ran. A credential sent a second time reads \`credential already used\`, with the code \`nonce_replay\`. A call with no credential reads \`no credential\`, and one whose credential was damaged on the way reads \`credential not readable\`.

## Resource binding

By default, a credential allows one call with one exact set of arguments. So a credential made for one file won't open another. And it works once: each accepted credential is remembered, and a second use is refused.

\`resource=\` says what a call acts on instead, as a path. With \`resource="reports/{path}"\`, a call for \`q3.txt\` acts on \`reports/q3.txt\`. That's what lets a grant for \`reports\` cover the tool, and a rule match whole folders. The credential then covers that path and nothing else. So name every argument that matters: \`resource="files/{limit}/{path}"\`, not \`files/{path}\`, with the one that may hold a \`/\` last. At start the server names each argument a template leaves out. For money, \`amount="amount"\` beside the resource names the argument that holds what a call spends.

- Every name in \`{}\` must be an argument of the tool. You hear at once if it isn't.
- A tool that takes arguments needs a template that names one. Under \`resource="reports"\`, every call to such a tool is refused, and the server's log shows a template that works.
- A value with a \`*\` in it is refused: a template fills in one name, never a pattern.
- An argument is text, a number, or true or false. A missing one, a list or an object is refused.
- A value can't lead out of what you wrote. After \`reports/\`, a full path such as \`/etc/passwd\` or a web address is refused.
- Put a character such as \`/\` between two fields, so that one text stands for one call.
- For a server you already have, say it by tool name: \`guard_server(server, resource={"read_report": "reports/{path}"})\`.
- A function of the arguments works too. It gets them as JSON values, the way a client sends them, before the tool's own checks run. That holds when your code calls the tool function itself too: for a tool \`ship(order: Order)\`, it reads \`a["order"]["id"]\`. The server can't show a function to its clients, so tell them what it returns.
- If your policy has \`trust.roots\`, the server names at start each protected tool with no \`resource=\`, because a grant for a path can't cover it.

## Opting a tool out

\`\`\`python
@mcp.tool(unprotected=True)
def health() -> str:
    return "ok"
\`\`\`

This logs a warning when the tool is registered, and on every call. Only leave out tools you're happy for anyone to call.

MCP resources and prompts are served as the SDK serves them, and they aren't checked. So keep anything that takes an action, or reads something sensitive, in a tool.

## Why the server and not the model

A model can be talked out of checking a policy. A tool server can't. It asks for a credential, checks the signature itself, applies its own rules, and runs nothing if any of that fails.

Working examples live in the repository. \`examples/mcp_server/\` guards a folder of files. \`examples/mcp_server_sqlite/\` guards a database: each call is signed for every argument it takes, and the policy lets the agent read the \`public.*\` tables and change nothing.
`,
      },
      {
        id: 'connect-an-assistant',
        title: 'Connect Codex or Claude Code to a protected server',
        summary:
          'One command stands between your AI assistant and a protected MCP server (such as one for your files or GitHub), and signs every tool call for it.',
        body: `
Somebody runs a protected MCP server, and gave you a grant for it. This guide connects your AI assistant (Codex, Claude Code or any other MCP client) to that server.

You run one command, once. After that your AI assistant uses the server's tools like any other tools. It never sees a credential and has nothing to learn: each call is signed on its way out.

## Before you start

You need two things from the server's owner: the server's address, and a grant. Install, make an identity, and send the owner the DID that the third line prints:

\`\`\`bash
pip install "vouch-protocol[mcp]"
vouch init -y
vouch whoami
\`\`\`

The owner makes the grant for that DID and sends you the file:

\`\`\`bash
vouch delegate --to did:key:z6Mk... --action read_report --target files --resource reports --valid-for 30d --out grant.json
\`\`\`

This grant ends after 30 days. In code a grant lasts 5 minutes unless you give \`valid_seconds\`; \`vouch delegate\` gives 1 hour unless you give \`--valid-for\`.

## Connect

\`\`\`bash
VOUCH_GRANT=grant.json vouch connect https://tools.example.org/mcp
\`\`\`

It connects once and shows what it will sign for you:

\`\`\`
Connected to files (https://tools.example.org/mcp)
   read_report  signed for reports/{path}
   pay          signed for its arguments, and spends its amount  (not in your grant)
   Under the grant /home/you/grant.json. It ends 2027-01-20 17:00 UTC
Saved as files. Add it to your AI assistant:
   Codex: codex mcp add files -- /home/you/.local/bin/vouch connect files
   Claude Code: claude mcp add files --scope user -- /home/you/.local/bin/vouch connect files
   Another MCP client: the command /home/you/.local/bin/vouch with the arguments connect files
\`\`\`

Copy the line for your AI assistant and run it. That's all.

If a tool fills in something when a call leaves it out, you see that too: \`signed for reports/{path}, with path = "index" when a call leaves it out\`. When your grant or your rules cover only some of a tool's calls, it says \`only what your grant covers\`.

## What happens at each call

1. Your AI assistant calls \`read_report\` with \`q3\`.
2. \`vouch connect\` signs that call as you saw it when you connected: here for \`reports/q3\`, under your grant, for the next 60 seconds.
3. The server checks it and runs the tool.

If your grant doesn't cover a call, it isn't sent. The AI assistant is told why, so it can tell you:

\`\`\`
read_report was not sent: it cannot be signed under the grant VOUCH_GRANT names: ...
\`\`\`

A new grant in the same file counts from the next call on. So does what you change with \`vouch connect files\` in a terminal, or in your own rules (\`--policy\`). You don't restart anything. Only other certificate files (\`--cert\`, \`--cert-key\`, \`--ca\`) need a new start of the connection in your AI assistant, and it tells you so.

If the connection to the server breaks during a call, the AI assistant gets the answer when the server still has it. If not, it gets an error that says whether the call may have run. So it can check before it tries again, for example before it pays twice. An answer of more than 64 MB ends in an error too.

If a server at a web address is started again, the next call goes on. If that server had just asked you something through your AI assistant, the question is closed, and your answer to it never counts for another one. A server that is a program belongs to your AI assistant: if it stops, start the connection again there.

## A server that is a program

Some MCP servers are a program your AI assistant starts. Put that program after \`--\`:

\`\`\`bash
VOUCH_GRANT=grant.json vouch connect -- python3 server.py
\`\`\`

The program doesn't get your key's settings, your grant or your policy. If it needs a setting of its own with the same name, say so: \`vouch connect -- env VOUCH_POLICY=server.json python3 server.py\`.

## You decide what is signed

The server says what each of its tools acts on, such as \`reports/{path}\`. You see that when you connect, and it is saved. If the server says something else later, your calls are still signed for what you saw. Run \`vouch connect files\` again to look at the server anew: it marks what is new and what changed.

That goes for what the server fills in too. If it fills in another path or another amount than the one you saw, a call that leaves it out isn't signed.

The same goes for the name of the server, the target. It comes from your grant, or from you with \`--target files\`. It never comes from the server, because it is what keeps a call signed for one server from being used at another.

To sign for something else than the server says, name the tool: \`--resource 'read_report=reports/{path}'\`. That stays your choice until you take it back with \`--resource 'read_report='\`.

## Good to know

- **No grant?** If the server trusts your own DID, leave \`VOUCH_GRANT\` out and give the target: \`vouch connect --target files https://tools.example.org/mcp\`.
- **Rules of your own:** \`--policy my-rules.json\` signs only what that file allows too. If the file next to it, \`vouch-revoked.json\`, names your agent, nothing is signed.
- **A server that asks for a certificate:** \`--cert alice.pem --cert-key alice.key\`, and \`--ca company-ca.pem\` if your company signs its own. The key file must open without a passphrase, because nobody can type one when an AI assistant starts this. See [the SPIFFE bridge](#spiffe-bridge).
- **Addresses** start with \`https://\`. Only a server on your own computer may use \`http://\`. If a server sends you on to another address, the call is not sent there.
- **Your connections:** \`vouch connect\` alone lists them. To take one out, delete its file in \`~/.vouch/connections\`. Your signing key and its passphrase are not in those files. What you typed in the address or in the command is.
- **Behind a company proxy,** the lines it prints carry your proxy settings along, so the server is also reached when your AI assistant starts this. A setting with a password in it is only named: give that one to your AI assistant's settings yourself.
- **In a script,** add \`--save\`. Without a terminal, the command waits for an MCP client.
- **A server that checks no signatures** gains nothing from this. When the server doesn't say that it checks them, the command tells you.
- **A server that wants a login** (OAuth or an API key) doesn't work with this command yet.

To protect a server of your own, see [A protected MCP server](#protected-mcp-server).
`,
      },
      {
        id: 'mcp-signer-setup',
        title: 'Set up the MCP signer',
        summary:
          'Let your AI assistant sign, inside limits you choose.',
        body: `
This guide helps you give an AI assistant such as Codex or Claude Code the ability to sign. Use it when the AI assistant itself should sign actions.

## Write the policy

\`\`\`bash
vouch init
vouch policy init --signer --action read
\`\`\`

The second command writes a policy that lets your signer sign \`read\`, and prints one line for Codex and one for Claude Code. Copy the one you need and run it. Run it again with another action to allow more. \`--target\` and \`--resource\` narrow it.

The line carries your own settings, such as the grant or the key file. It never prints a key or a passphrase. When the signer refuses a request, the answer holds the command that allows it. Run it, then start the server again.

## Under a grant

If someone gave this agent a grant, start the server with \`VOUCH_GRANT=grant.json\`. It then signs only what the grant covers, and a request that brings a grant of its own is refused.

To let an AI assistant call a server that already guards its tools, use [Connect Codex or Claude Code](/help/#connect-an-assistant) instead.
`,
      },
      {
        id: 'protect-an-endpoint',
        title: 'A protected web endpoint',
        summary:
          'Add one dependency so your API turns away callers with no trusted credential, and see what each other check covers.',
        body: `
This guide helps you protect a web API, so only callers with a credential from someone you trust get through. Use it for a FastAPI or Starlette app, a server in another language, a Hasura GraphQL endpoint, or to see what Vouch Protocol checks for models, media and agent cards.

A route guard sits in front of your handler. Before your code runs, it:

1. reads the credential from the \`Vouch-Credential\` header
2. checks it
3. checks that it names this exact call
4. answers 401, 403, 503 or 413 if anything fails

## Install

\`\`\`bash
pip install "vouch-protocol[fastapi]"
\`\`\`

That adds FastAPI. The Hasura webhook handler needs Flask (\`pip install "vouch-protocol[hasura]"\`).

## Say who may call you

Who may call, and what each caller may do, goes in the policy file. \`vouch policy init --root yourcompany.com --target api.example.com\` writes one for agents that hold a grant from your company. This one trusts one issuer instead (a did:key issuer also needs its [second key pinned](/help/#two-keys)):

\`\`\`json
{
  "version": 1,
  "target": "api.example.com",
  "trust": { "issuers": ["did:key:z6Mk..."] },
  "rules": [
    { "did": "did:key:z6Mk...", "allow": [{ "action": "charge", "resource": "**" }] }
  ]
}
\`\`\`

\`\`\`python
from fastapi import Depends, FastAPI
from vouch.guard.fastapi import RouteGuard

app = FastAPI()
route_guard = RouteGuard()      # one per app; reads vouch-policy.json

@app.post("/charge")
async def charge(passport=Depends(route_guard(action="charge"))):
    return {"agent": passport.issuer}
\`\`\`

For a route that reads, say what it acts on. The template is filled from the route's own path, so a grant for \`reports\` covers it. The signature then covers that resource, and not the body or the query:

\`\`\`python
@app.get("/reports/{name}")
async def read(passport=Depends(route_guard(action="read", resource="reports/{name}"))):
    return {"agent": passport.issuer}
\`\`\`

## How the caller sends the credential

The credential names the action, the target and the exact request.

- The resource is the method and the URL (\`GET <url>\`), so a credential for a GET can't be used for a DELETE.
- For a POST, PUT or PATCH, and a DELETE that has a body, a fingerprint of the body follows (\`POST <url>#sha256:<hex>\`). So a credential for one request can't be used for another.

\`http_resource\` builds the resource. The caller puts the credential in the \`Vouch-Credential\` header:


\`\`\`python
import json
from vouch import AgentIdentity
from vouch.guard import http_resource

caller = AgentIdentity(persist=False)      # in your deployment, the issuer is a separate service or agent
body = b'{"amount": 10}'
credential = caller.sign(
    action="charge",
    target="api.example.com",
    resource=http_resource("POST", "https://api.example.com/charge", body),
    valid_seconds=60,
)
headers = {"Vouch-Credential": json.dumps(credential)}
\`\`\`

Send those headers with the request. A request without the header gets a 401. Your API only needs the issuer's DID in its policy.

The guard won't be built until the policy says who may call it. Use one of these in \`trust\`:

- \`issuers\`: only these DIDs. Their keys come from the DID itself (offline for a \`did:key\`, from the DID document for a \`did:web\`).
- \`keys\`: a map of DID to public Multikey, checked offline.
- \`roots\`, with \`acceptDelegates\`: issuers you trust, or the start of permission chains you trust.
- \`allowAnyIssuer\`: an endpoint that's open on purpose. Any caller whose key can be looked up is accepted (a fresh \`did:key\` is enough). The rules still apply.

More options:

- \`resource=\` on the dependency gives a fixed string, a template, or a function of the request, in place of the URL.
- \`amount="body:total"\` names what a request spends, here \`total\` at the top of the JSON body. Write the place your route reads: \`body:total\`, \`path:total\` or \`query:total\`. A spending cap in the caller's grant then holds for it. A plain \`total\` works too. If your route does not declare it, the guard logs once where it read it and what to write. A request that also says it somewhere else, or under a name such as \`Total\` or \`order.total\`, is refused. So is an upload beside an amount in the URL. Write \`body_has_no_amount=True\` when the route never takes the amount from its body. If your route uses that name for two things, or doesn't read it, the guard raises an error that says what to change.
- \`bind_body=False\` leaves the body out. A route that takes a form or an upload needs this or \`resource=\`, because FastAPI has read the body before the guard runs.
- \`credential.maxBytes\` (default 256 KiB) caps what the guard reads. A header or body over it gets a 413.
- The scheme and host come from the request, so put the app behind a proxy that sets them.

A refusal answers with a status code, and the body carries the reason from a fixed list:

- **401** when we don't know who the caller is: no credential, one that can't be read, untrusted issuer, didn't verify, already used, revoked or suspended.
- **403** when we know who it is, but it's not allowed: the call doesn't match, the rules, freshness.
- **503** when the guard couldn't answer: busy, or the status or replay store isn't available.
- **413** when the request is too large.

## In other languages {#endpoint-other-languages}

The same check runs in TypeScript, Go, Rust, C++, .NET, Java and Swift (Go, Rust, C++, .NET, Java and Swift new in 5.1.0). It reads the same policy file, wants the same \`Vouch-Credential\` header, and gives the same answers and status codes.

| Language | What to call |
|---|---|
| TypeScript | \`checkRequest\` |
| Go | \`signer.NewHTTPGuard(gate).Protect(handler, route)\` |
| Rust | \`sdk::HttpGuard::check\` |
| C++ | \`vouch::HttpGuard::check\` |
| .NET | \`HttpGuard.Check\` |
| Java | \`HttpGuard.check\` |
| Swift | \`HttpGuard.check(_:_:)\` |

In Go, one line guards a route:

\`\`\`go
h := signer.NewHTTPGuard(gate)
mux.Handle("POST /charge", h.Protect(chargeHandler, signer.HTTPRoute{Action: "charge", Amount: "body:total"}))
\`\`\`

In the other languages you hand the guard the request (its method, scheme, target, headers and body) and the route's action. On a no, send back the status and body it gives you. Each SDK's README has a short example.

To know which workload sends the request, give the guard the certificate authorities you accept and hand it the client certificate chain your TLS layer checked: \`HttpCall::peer_certificate\` in Rust and C++, \`HttpCall.PeerCertificate\` in .NET, \`peerCertificate(chain)\` on the \`HttpCall\` in Java, \`HttpCall(..., peerCertificate: chain)\` in Swift, and \`h.PeerCertificate\` in Go. The guard reads the caller's SPIFFE ID from that certificate and from nothing else in the request. See [the SPIFFE bridge](/help/#spiffe-bridge).

## Each credential works once {#replay-memory}

A guard remembers every credential it accepts until it expires, so the same credential can't be used twice. The second use gets a 401 with \`credential already used\`, and the code \`nonce_replay\`.

That memory belongs to one process. With several workers, give them one shared store in the policy: \`"network": {"replayStore": "redis://..."}\` (needs the \`redis\` extra).

The memory keeps each credential for two more minutes after it ends. So setting the server's clock back by two minutes or less changes nothing, unless the store is full. If the clock jumped further ahead and is then set back, the guard can't tell which credentials were used before. It then refuses calls with "the replay store could not answer", until the clock passes the end of every credential it no longer holds. In Python, a shared Redis store keeps each credential until a minute after it ends. Keep the clocks of the guards and of the Redis server within a minute of each other (NTP). In TypeScript and Go, pass a shared store in code.

The caller signs a new credential for every request.

## A credential that runs out during the check {#late-credential}

A check can take a few seconds, for example when it looks up a key or a status list on the web. If the credential's time runs out in those seconds, it is refused. The same goes for anything the check depends on, such as a grant above it or a status list. This holds in Python, TypeScript and Go. The C++, .NET, JVM and Swift agents also refuse a credential that has ended by the time it is marked as used.

So give a credential enough time for the check, and sign a new one if it ran out.

## Hasura

\`HasuraWebhook\` takes the URL of your GraphQL endpoint, and reads the policy file by itself.

1. The credential comes in the \`Vouch-Credential\` header. Its action is \`hasura.request\`, and its resource is that URL. Hasura takes headers up to 1 MB, but a proxy in front of it may stop at 8 KB. In nginx, set \`large_client_header_buffers 4 64k;\`.
2. The webhook checks it, then maps the issuer to a Hasura role.

Who may call goes in the policy file, as for any guard. To refuse a revoked DID, pass your own guard with a revocation registry: \`HasuraWebhook(Guard(revocation_registry=registry), ...)\`.

\`\`\`python
from vouch.guard.hasura import HasuraWebhook, RoleMapping

webhook = HasuraWebhook(                     # reads vouch-policy.json
    resource="https://api.acme.com/v1/graphql",
    roles=RoleMapping(
        org_roles={"acme.com": "acme_admin"},                         # this exact DID
        org_prefix_roles={"did:web:acme.com:agents:": "acme_agent"},  # every DID under it
    ),
)
ok, session_vars = webhook.authenticate(request.headers)
\`\`\`

How roles are given:

- \`org_roles\` names exact DIDs. A bare domain such as \`acme.com\` means the one DID \`did:web:acme.com\`, and never covers other paths or subdomains of that host.
- \`org_prefix_roles\` lists a prefix that gives its role to every DID under it.
- \`did_roles\` maps one exact DID.
- An issuer acting through a permission chain gets \`delegated_role\`.

Success returns \`(True, session variables)\`, and a refusal returns \`(False, {"error": reason})\`. \`create_webhook_app(guard, resource=...)\` serves it as a small Flask app (needs the \`hasura\` extra). It takes both of Hasura's webhook modes. With \`HASURA_GRAPHQL_AUTH_HOOK_MODE=POST\` Hasura sends the client's headers in a JSON body, so the webhook server's own header limit does not matter.

## Models, media, transports and agent cards {#what-each-check-covers}

Each of these checks something specific. Say whom you trust, and the verifier does the rest.

| Item | What the check covers |
|---|---|
| Model files (\`vouch.integrations.safetensors\`, \`vouch.integrations.mlflow\`) | The credential is bound to a SHA-256 over the whole artifact: for safetensors, the whole file except the credential (header, tensor names, dtypes, shapes, offsets and the weights); for MLflow, the whole file tree. Verifying needs \`expected_issuer=\`, \`public_key=\` or \`trusted_root=\`. Files signed by the first versions are refused, with a reason that asks you to sign them again. |
| C2PA media | C2PA is a standard for labelling where a picture or sound came from. A manifest counts as valid only when its own state is Valid or Trusted and it reports no failures. A name written into a manifest isn't an identity: identity comes from a Vouch Protocol credential tied to it. A version 2 identity covers the DID, name, email, dates, what the image shows, the signing certificate, the title and the claim generator. So an identity copied into another manifest reads as unverified. The result lists \`unverified_fields\` for anything no identity covers. Only manifests inside the file are read, and nothing is fetched. Audio signing needs a certificate chain and an Ed25519 key. With c2pa-python 0.29 and later, a manifest whose signing CA isn't in \`trust_anchors\` is reported invalid (\`signingCredential.untrusted\`), even when a real CA issued the certificate. To check files from real cameras and editing tools, pass the PEM file of the C2PA trust list as \`trust_anchors\` (plus the test CA when you check your own test files). |
| Native media signatures | The signer's key is checked against the DID the record names, and every field the verifier shows is signed. The record has two signatures, Ed25519 and ML-DSA, and a check needs both. Record version 3.2 is current: it covers the whole file. Versions 3.1 and 3.0 still verify, with a warning, and \`vouch media verify IMAGE --min-version 3.2\` accepts only records that cover the whole file. |
| Media server | \`vouch media serve\` (\`vouch.servers.media\`) listens on \`127.0.0.1:21001\`. Change that with \`VOUCH_MEDIA_HOST\` and \`VOUCH_MEDIA_PORT\` (or \`--host\` and \`--port\`). Every request except the health checks sends \`Authorization: Bearer <token>\`. The token is \`VOUCH_MEDIA_TOKEN\`, or the one the server keeps in \`$VOUCH_DIR/media-token\`, which also limits it to this machine. Any other address needs a token. It signs with the key \`VOUCH_KEY\` names. The policy file's \`network.allowedOrigins\` and \`network.allowedHosts\` say which web origins and host names it serves. Pass \`--trust-anchors\` the PEM file of the C2PA trust list (and your own CA): with c2pa-python 0.29 and later, \`/verify\` reports every manifest whose CA is not in it as invalid, including images the server signed itself. A PEM file with text around the certificates is accepted. |
| Signing sidecar | The SDK clients talk to the one Go sidecar (port 8877). A browser origin must be listed in the policy's \`network.allowedOrigins\`, and then every call carries a token (the sidecar makes one in \`~/.vouch/sidecar-token\` if you set none). With \`signing.consent\` set to \`first-use\` or \`always\`, the sidecar asks the person at the machine before it signs. \`POST /sign/content\` signs text for a web page or a browser extension. |
| Browser extension | It signs with its own key, kept in your browser. A signer you haven't trusted shows as "Not verified", with a "Trust this key" button. Trusting a key takes a click and a confirmation. If a later block for the same email is signed by a different key, it shows "Identity Changed!". |
| A2A agent cards | \`vouch.guard.a2a.check_agent_card(guard, card)\` needs the issuer to be in \`trust.issuers\`, \`trust.keys\` or \`trust.roots\`. Otherwise the card checks out only when its issuer is the \`did:web\` of the same host as the card's https url. The same goes for every other address where the card says the agent can be called, such as each entry of \`supportedInterfaces\`. Under a grant from one of \`trust.roots\`, the grant's target lists every address in the card, as one text or as a list. The provider's website, the documents, the icon and the login service may be on any host. Each address is a plain https address (\`http://localhost\` will do on your own computer), and an interface's \`tenant\` is one plain name. Signing a card checks the same, and says which address to change. The credential carries a fingerprint of the whole card, so a credential moved onto another card is refused. |
| AAT chains | \`verify_chain_file(path, expected_root=...)\` takes the root key from your own configuration. The MCP signer reads it from \`--aat-root-key\`. |
| Transports | Outgoing requests go to the address that was checked. A rendezvous (a meeting point where agents find each other) keeps a record only when its sequence number is newer than the one it holds for that DID, and keeps a record for 24 hours at most. The client refuses a record for another facet, a record with no sequence number, and one older than the newest it has accepted. The server limits how fast one source can add new records (answering 429), reads at most 16 KiB per record and holds at most 100,000 records. An envelope's \`content_digest\` is a plain hash that catches accidental damage. The proof inside the payload is what proves who sent it. |
| Claude Code attribution | The hooks sign each edit with an AI-session key kept in \`~/.vouch/attribution-keys/\`. \`vouch attribute verify --ai-key did:key:...\` pins the AI key you expect. |

The agent card, OpenAI and Hasura checks are also in the TypeScript, Go, Rust, C++, .NET, Java and Swift SDKs, under each language's own spelling of the same names.
`,
      },
      {
        id: 'signed-media',
        title: 'Sign pictures and sound',
        summary:
          'Sign a picture or a sound and check who made it, in any of eight languages.',
        body: `
This guide helps you sign a picture or a sound and check who made it. Use it when your agent or your app publishes media. It works in Python, TypeScript, Go, Rust, C++, .NET, Java and Swift (new in 5.0.0 outside Python).

Signing gives you a signed record, a short text you keep beside the file. Anyone with the file and the record can check them. Your own code opens the pictures and sound, and Vouch Protocol signs and checks the bytes you give it.

## Sign a picture and check it {#sign-media}

Pass \`publicKey\` when you check, to name the signer you expect.

In every language, the record has two signatures, Ed25519 and ML-DSA, and a check needs both. A \`did:key\` names the Ed25519 key alone, so give the ML-DSA key too. A \`did:web\` document lists both, and the check reads them there. If the check says \`post_quantum_required\`, the record was made with an older version: read it with \`require_post_quantum=False\`, or \`vouch media verify photo.jpg --no-require-post-quantum\`. A signer with no ML-DSA key is refused: run \`vouch init --add-post-quantum-key\`, or sign with \`post_quantum=False\`.

### Python

\`\`\`python
# pip install "vouch-protocol[media]"
from vouch.profiles.media.native import sign_image_native, verify_image_native

signed = sign_image_native("photo.jpg", signer, signer.get_did(), "Ana")   # signer: a vouch.Signer
print(verify_image_native(signed.output_path, public_key=signer).is_valid)

# Someone else has your DID and your ML-DSA key ("vouch whoami --mldsa-key" prints it).
ml_key = signer.public_key_mldsa_multikey()
print(verify_image_native(signed.output_path, mldsa_public_key=ml_key).is_valid)
\`\`\`

### TypeScript

\`\`\`typescript
import { signImageNative, verifyImageNative } from '@vouch-protocol-official/sdk';

const { record } = signImageNative(data, seed, { did, displayName: 'Ana' });   // seed: your 32-byte private key
console.log(verifyImageNative(data, record).valid);
\`\`\`

### Go

\`\`\`go
// import "github.com/vouch-protocol/vouch/go-sidecar/media"
signed, err := media.SignImageNative(data, seed, media.Members{"did": did, "displayName": "Ana"})
answer, err := media.VerifyImageNative(data, signed["record"].(string), nil, media.Host{})
// answer["valid"]
\`\`\`

### Rust

\`\`\`rust
// vouch-core with features = ["sdk"]
use vouch_core::sdk::{sign_image_native_with, verify_image_native, MediaHost};
use vouch_core::serde_json::json;

let signed = sign_image_native_with(&data, &agent, json!({"displayName": "Ana"}))?;   // agent: an AgentIdentity
let record = signed["record"].as_str().unwrap_or_default();
let keys = json!({"mldsaPublicKey": agent.public_key_mldsa_multikey()});
let answer = verify_image_native(&data, record, keys, &MediaHost::default())?;
// answer["valid"]
\`\`\`

### C++

\`\`\`cpp
#include "vouch_media.hpp"

vouch::Json members = vouch::Json::object();
members.set("did", vouch::Json::text(did));
members.set("displayName", vouch::Json::text("Ana"));
auto signed_file = vouch::media::sign_image_native(data, seed, members);
auto answer = vouch::media::verify_image_native(data, signed_file.at("record").as_text());
// answer.at("valid").as_boolean()
\`\`\`

### .NET

\`\`\`csharp
var signed = VouchMedia.SignImageNative(data, seed, new JsonObject { ["did"] = did, ["displayName"] = "Ana" });
var answer = VouchMedia.VerifyImageNative(data, (string)signed["record"]!);
// answer["valid"]
\`\`\`

### Java

\`\`\`java
var signed = VouchMedia.signImageNative(data, seed, Map.of("did", did, "displayName", "Ana"));
var answer = VouchMedia.verifyImageNative(data, (String) signed.get("record"));
// answer.get("valid")
\`\`\`

### Swift

\`\`\`swift
let signed = try VouchMedia.signImageNative(data, seed: seed, members: ["did": did, "displayName": "Ana"])
let answer = try VouchMedia.verifyImageNative(data, record: signed["record"] as! String)
// answer["valid"]
\`\`\`

## More you can do with media {#more-media}

| What you want to do | Names (TypeScript spelling) |
|---|---|
| Sign what made an AI output, and check it | \`signInferenceProvenance\`, \`verifyInferenceProvenance\`, \`checkReplay\` |
| Say who wrote which line of a file | \`observeAttribution\`, \`recordAttributionEdit\`, \`finalizeAttribution\`, \`verifyAttributionManifest\`, \`blameAttribution\` |
| Mark a sound, and find the mark | \`embedWatermark\`, \`detectWatermark\` |
| Work with C2PA manifests and usage rules | \`mediaManifest\`, \`manifestStore\`, \`c2paStep\`, \`covenant\`, \`checkCovenantCompliance\` |

Each language spells these its own way. For example \`embedWatermark\` is \`embed_watermark\` in Rust and C++, \`EmbedWatermark\` in Go and .NET, and \`embedWatermark\` in Java and Swift. A watermark shows that a sound was marked, and the signed record says who made it.

## In other languages {#media-languages}

TypeScript, Go, Rust, C++, .NET, Java and Swift can sign a picture or a sound and check who made it too. Your own code opens the files.

\`\`\`typescript
import { signImageNative, verifyImageNative } from '@vouch-protocol-official/sdk';

const signed = signImageNative(data, seed, { did, displayName: 'Ana' });
\`\`\`

| | Sign a file | Check it |
|---|---|---|
| Python | \`sign_image_native\` | \`verify_image_native\` |
| TypeScript, Java, Swift | \`signImageNative\` | \`verifyImageNative\` |
| Go, .NET | \`SignImageNative\` | \`VerifyImageNative\` |
| Rust, C++ | \`sign_image_native\` | \`verify_image_native\` |

The same languages can send a credential in a sealed envelope (\`buildEnvelope\`, \`openEnvelope\`), sign where an agent can be reached (\`buildRouteRecord\`, \`verifyRouteRecord\`), and check a signed tool before calling it (\`signTool\`, \`checkTool\`).

New in 5.0.0: these outside Python.
`,
      },
      {
        id: 'envelopes-routes-tools',
        title: 'Envelopes, routes and signed tools',
        summary:
          'Send a credential in a sealed envelope, sign where an agent can be reached, and check a tool before you call it.',
        body: `
This guide helps you send a credential to another agent and check a tool before you call it. Use it when your agents talk to other people's agents or tools. It works in Python, TypeScript, Go, Rust, C++, .NET, Java and Swift (new in 5.0.0 outside Python).

- A **sealed envelope** carries a credential with a seal that shows it arrived whole. The proof inside the credential says who sent it, so check it with your usual verify call.
- A **route record** is where an agent can be reached, signed by the agent. Use \`acceptRouteRecord\` with the DID you are looking for.
- A **signed tool** carries its publisher's proof over its name, description and input schema. Check it before you call it.

The **transport manager** tries your transports in order and uses the first one that reaches the peer. You write the transports, so your code does the connecting. \`scanText\` finds private keys in a text before you send it.

## Envelopes, routes and tools in each language {#envelope-code}

In these examples, \`credentialJson\` is the signed credential as JSON text.

### Python

\`\`\`python
from vouch.profiles.transport import build_envelope, build_route_record
from vouch.profiles.transport.envelope import VouchEnvelope
from vouch.tools.tool_registry import sign_tool, verify_tool

envelope = build_envelope(from_did=did, to_did=peer_did, payload=credential)
opened = VouchEnvelope.from_wire(envelope.to_wire())          # checks the seal

route = build_route_record(did=did, endpoint="https://a.example/inbox", private_key=private_key)
print(route.verify())

tool = sign_tool(signer, {"name": "read", "description": "Reads."})
print(verify_tool(tool, signer))
\`\`\`

### TypeScript

\`\`\`typescript
import { buildEnvelope, openEnvelope, buildRouteRecord, verifyRouteRecord,
  signTool, checkTool } from '@vouch-protocol-official/sdk';

const { wire } = buildEnvelope({ from: did, to: peerDid, payload: JSON.stringify(credential) });
const opened = openEnvelope(wire);                              // checks the seal

const { record } = buildRouteRecord({ seedB64, did, endpoint: 'https://a.example/inbox' });
console.log(verifyRouteRecord({ record }).valid);

const { tool } = signTool({ seedB64, did, tool: JSON.stringify({ name: 'read', description: 'Reads.' }) });
console.log(checkTool({ tool, publishers: { [did]: did } }).allowed);
\`\`\`

### Go

\`\`\`go
// import ".../go-sidecar/transport" and ".../go-sidecar/tools"
built, err := transport.BuildEnvelope(transport.Members{"from": did, "to": peerDid, "payload": credentialJson})
opened, err := transport.OpenEnvelope(built["wire"].(string))

route, err := transport.BuildRouteRecord(transport.Members{"seedB64": seedB64, "did": did, "endpoint": "https://a.example/inbox"})
checked, err := transport.VerifyRouteRecord(transport.Members{"record": route["record"]})

signed, err := tools.SignTool(tools.Members{"seedB64": seedB64, "did": did, "tool": toolJSON})
answer, err := tools.CheckTool(tools.Members{"tool": signed["tool"], "publishers": map[string]string{did: did}})
\`\`\`

### Rust

\`\`\`rust
// vouch-core with features = ["sdk"]
use vouch_core::sdk;
use vouch_core::serde_json::json;

let built = sdk::build_envelope(json!({"from": did, "to": peer_did, "payload": credential_json}))?;
let opened = sdk::open_envelope(built["wire"].as_str().unwrap_or_default())?;

let route = sdk::build_route_record(json!({"seedB64": seed_b64, "did": did, "endpoint": "https://a.example/inbox"}))?;
let checked = sdk::verify_route_record(json!({"record": route["record"]}))?;

let signed = sdk::sign_tool(json!({"seedB64": seed_b64, "did": did, "tool": tool_json}))?;
let answer = sdk::check_tool(json!({"tool": signed["tool"], "publishers": {did: did}}))?;
\`\`\`

### C++

\`\`\`cpp
// #include "vouch_media.hpp"; each call takes a vouch::Json object of members
auto built = vouch::transport::build_envelope(envelope_members);   // from, to, payload
auto opened = vouch::transport::open_envelope(built.at("wire").as_text());
auto route = vouch::transport::build_route_record(route_members);  // seedB64, did, endpoint
auto checked = vouch::transport::verify_route_record(check_members);  // record
auto signed_tool = vouch::tools::sign_tool(tool_members);          // seedB64, did, tool
auto answer = vouch::tools::check_tool(publisher_members);         // tool, publishers
\`\`\`

### .NET

\`\`\`csharp
var built = VouchTransport.BuildEnvelope(new JsonObject { ["from"] = did, ["to"] = peerDid, ["payload"] = credentialJson });
var opened = VouchTransport.OpenEnvelope((string)built["wire"]!);

var route = VouchTransport.BuildRouteRecord(new JsonObject { ["seedB64"] = seedB64, ["did"] = did, ["endpoint"] = "https://a.example/inbox" });
var checkedRoute = VouchTransport.VerifyRouteRecord(new JsonObject { ["record"] = (string)route["record"]! });

var signed = VouchTools.SignTool(new JsonObject { ["seedB64"] = seedB64, ["did"] = did, ["tool"] = toolJson });
var answer = VouchTools.CheckTool(new JsonObject { ["tool"] = (string)signed["tool"]!, ["publishers"] = new JsonObject { [did] = did } });
\`\`\`

### Java

\`\`\`java
var built = VouchTransport.buildEnvelope(Map.of("from", did, "to", peerDid, "payload", credentialJson));
var opened = VouchTransport.openEnvelope((String) built.get("wire"));

var route = VouchTransport.buildRouteRecord(Map.of("seedB64", seedB64, "did", did, "endpoint", "https://a.example/inbox"));
var checked = VouchTransport.verifyRouteRecord(Map.of("record", route.get("record")));

var signed = VouchTools.signTool(Map.of("seedB64", seedB64, "did", did, "tool", toolJson));
var answer = VouchTools.checkTool(Map.of("tool", signed.get("tool"), "publishers", Map.of(did, did)));
\`\`\`

### Swift

\`\`\`swift
let built = try VouchTransport.buildEnvelope(["from": did, "to": peerDid, "payload": credentialJson])
let opened = try VouchTransport.openEnvelope(built["wire"] as! String)

let route = try VouchTransport.buildRouteRecord(["seedB64": seedB64, "did": did, "endpoint": "https://a.example/inbox"])
let checked = try VouchTransport.verifyRouteRecord(["record": route["record"]!])

let signed = try VouchTools.signTool(["seedB64": seedB64, "did": did, "tool": toolJSON])
let answer = try VouchTools.checkTool(["tool": signed["tool"]!, "publishers": [did: did]])
\`\`\`
`,
      },
      {
        id: 'github-app',
        title: 'The Gatekeeper GitHub App',
        summary:
          'Block unsigned commits and apply your team policy on every pull request. One click to install.',
        body: `
This guide helps you check the commits on every pull request in your GitHub repository. Use it when you want unsigned or unknown commits flagged before they're merged.

## What it does

Vouch Gatekeeper watches for \`pull_request.opened\` and \`pull_request.synchronize\` events. For each pull request:

1. It checks commit signatures with GitHub's own SSH and GPG checks.
2. If a commit isn't signed that way, it checks the Vouch Protocol registry instead.

## Zero-config policy

By default, an org member with a signed commit is allowed. You don't need to set anything.

## Custom policy

Add \`.github/vouch-policy.yml\` to your repo:

\`\`\`yaml
allowlist:
  - did:web:alice.example.com
  - did:key:z6Mk...
blocklist: []
require_signed_commits: true
require_co_authored_with_did: false
\`\`\`

## Install

GitHub App URL: [github.com/apps/vouch-gatekeeper](https://github.com/apps/vouch-gatekeeper) (see the live install in the repo's \`github-app/app-manifest.json\`).

When you install it, the app opens a pull request that adds the protection badge to your README:

\`\`\`md
![Vouch Protected](https://api.vouch-protocol.com/api/badge/{owner}/{repo})
\`\`\`

## Architecture

It's a FastAPI service (\`github-app/main.py\`, about 1,000 lines).

- The webhook is at \`/webhook\`.
- The badge is at \`/api/badge/{owner}/{repo}\`.
- Setup starts at \`/setup\`, goes through GitHub sign-in (OAuth), and comes back to \`/setup/callback\`.
`,
      },
      {
        id: 'leak-check',
        title: 'Stop a leaked key in a pull request',
        summary:
          'A GitHub Action that fails a pull request when a private Vouch Protocol key is in it.',
        body: `
A private key pasted into code is easy to miss in review. This check reads the repository on every pull request and turns red when it finds one.

## Add it

Save this as \`.github/workflows/vouch-leak-check.yml\`:

\`\`\`yaml
name: Vouch Protocol leak check
on: [pull_request]

jobs:
  leak-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: vouch-protocol/vouch/actions/vouch-scan@main
\`\`\`

That is the whole setup.

## Settings

| Input | What it does | Default |
|---|---|---|
| \`path\` | The folder to scan | \`.\` |
| \`severity\` | Fail at this level or above: \`critical\`, \`high\`, \`medium\`, \`low\` | \`critical\` |
| \`version\` | Use one version of \`vouch-protocol\` | the newest |

To run the same check on your own computer: \`vouch scan .\`

For a whole organisation, the [Gatekeeper GitHub App](/help/#github-app) does this with no file to add.
`,
      },
    ],
  },
  {
    id: 'deployment',
    title: 'Running in production',
    description:
      'Run the sidecar that holds your agent\'s key, keep the key in a cloud KMS, fence the agent off from your files, and watch it all with metrics.',
    articles: [
      {
        id: 'sidecar-deployment',
        title: 'Deploying the sidecar',
        summary:
          'Run the signing sidecar in production: get it, configure it, check its health and scale it.',
        body: `
This guide helps you run the sidecar in production. The sidecar is the small program that holds your agent's key and signs for it. Use it when you move from your laptop to real servers or Kubernetes.

## Get the container image

The sidecar is published as a ready-made image for Intel and Arm machines:

\`\`\`bash
docker pull ghcr.io/vouch-protocol/sidecar:latest
\`\`\`

Each release also has its own version tag, such as \`ghcr.io/vouch-protocol/sidecar:1.0.0\`. Pin a version in production. The image holds one binary and runs as a non-root user.

This is the one sidecar. The Python \`vouch sidecar\` and the TypeScript \`vouch-sidecar-ts\` commands find this binary and start it. You can also point \`VOUCH_SIDECAR_BIN\` at one you already have, or download the binary for your platform from a \`sidecar-v*\` release on GitHub.

The sidecar needs a policy file, \`vouch-policy.json\`, and won't start without one.

- Its \`rules\` say what the sidecar may sign. They name the sidecar's own DID. A \`"*"\` rule is for the callers \`trust\` accepts, so it counts for the sidecar only when its DID is one of them, or when it signs under a grant that starts at a root in \`trust.roots\`.
- Its \`signing\` section sets how long a credential lasts, whether to add the post-quantum proof, and whether to ask a person first in the browser.

\`vouch policy init --signer --action transfer\` writes one that lets this machine's own identity sign \`transfer\` and nothing else. \`vouch policy check\` tells you if it's right.

Run it next to your agent, in the folder that holds your policy file:

\`\`\`bash
docker run --rm -p 127.0.0.1:8877:8877 \\
  --user "$(id -u):$(id -g)" -e HOME=/home/vouch \\
  -e VOUCH_SIDECAR_TOKEN -e VOUCH_POLICY=/policy/vouch-policy.json \\
  -v "$HOME/.vouch/keys:/home/vouch/.vouch/keys:ro" \\
  -v "$PWD:/policy:ro" \\
  ghcr.io/vouch-protocol/sidecar:1.0.0 --host 0.0.0.0
\`\`\`

\`vouch init\` saves identity files so only you can read them. That's why the container runs as your own user. It finds the identity in the mounted folder the same way the sidecar does on your machine.

Mount the folder and not the file alone. A container that has only the file doesn't see what \`vouch revoke\` changes.

If the identity is locked with a passphrase, pass it in with \`-e VOUCH_KEY_PASSPHRASE\`. The Go sidecar opens a locked identity with that variable, or asks for the passphrase when run in a terminal. If the variable is set but the identity file isn't locked, it refuses to start. That way, if someone swaps a locked file for an unlocked one, you notice.

Inside a container, the sidecar listens on all addresses so the port mapping can reach it. That's why it asks for \`VOUCH_SIDECAR_TOKEN\`. In a Kubernetes pod, where your agent shares localhost with the sidecar, leave \`--host\` and the token out. Over plain http the SDK clients send a token only to a nearby sidecar: one on this machine, at a private address such as \`172.18.0.2\`, or named by one word with no dot, such as \`vouch-sidecar\`. For a sidecar anywhere else, use an https address.

With Docker Compose, the simplest way is to let your app share the sidecar's network. Then your app reaches the sidecar at \`http://127.0.0.1:8877\`, and \`--host\` and the token stay out:

\`\`\`yaml
services:
  llm-app:
    image: your-llm-app
    network_mode: "service:vouch-sidecar" # shares localhost with the sidecar
    depends_on:
      - vouch-sidecar

  vouch-sidecar:
    image: ghcr.io/vouch-protocol/sidecar:1.0.0
    user: "1000:1000" # your own user and group ids, from \`id -u\` and \`id -g\`
    environment:
      HOME: /home/vouch
      VOUCH_POLICY: /policy/vouch-policy.json
    volumes:
      - ~/.vouch/keys:/home/vouch/.vouch/keys:ro
      - ./:/policy:ro # the folder with vouch-policy.json
\`\`\`

Would you rather keep your app on its own network? Start the sidecar with \`--host 0.0.0.0\` and \`VOUCH_SIDECAR_TOKEN\`. In your app, set \`VOUCH_SIDECAR_URL=http://vouch-sidecar:8877\` and the same \`VOUCH_SIDECAR_TOKEN\`. The SDK clients send the token to \`vouch-sidecar\` over plain http, because it is a one-word service name.

Every published image is signed with cosign and carries a record of how it was built. To check an image came from this repository's release workflow:

\`\`\`bash
gh attestation verify oci://ghcr.io/vouch-protocol/sidecar:1.0.0 --repo vouch-protocol/vouch
\`\`\`

To build the image yourself, run \`docker build -t vouch-sidecar .\` inside the \`go-sidecar\` folder.

## Key provisioning

Three ways to give the sidecar its key, best first:

1. **Cloud KMS:** mount AWS or Google credentials and start the sidecar with \`--key kms:aws:alias/vouch-agent\` or \`--key kms:gcp:projects/.../cryptoKeyVersions/1\` (or set \`VOUCH_KEY=kms:aws:alias/vouch-agent\`). The private key never leaves the cloud service. A cloud key can't be used with \`signing.hybrid\`.
2. **Init container:** fetch a key file from Vault or AWS Secrets Manager, write it to an in-memory (tmpfs) volume, and point \`VOUCH_KEY\` at the file.
3. **The key written straight into \`VOUCH_KEY\`:** fine for development only.

A key file uses the one Multikey format (see "Pointing a service at a key" in [Managing DIDs and Keys](#did-management)). \`vouch keys convert\` turns an older key into one.

## Health check

\`GET /health\` returns 200 OK, with a JSON body saying whether it's ready and when it last signed.

## Heartbeats from the sidecar

Put \`"heartbeat": {"vitals": ["did:key:z6Mk..."], "client": {"vitals": "https://vitals.example.com", "interval": "60s"}}\` in the policy, and the sidecar sends a heartbeat signed with its own key to that vitals service every interval, and gets back a live pass.

A heartbeat holds facts only: how many requests the sidecar signed, and when it signed the last. It shows the sidecar is running and holds its key. It does not show that the agent behind it behaves.

Signing never waits for a heartbeat. While the vitals service is down, the sidecar keeps signing and tries again after a short wait that grows with each failure (about 1 second, then 2, 4 and so on) up to one interval. When its last live pass ends, guards that ask for one refuse its calls until a heartbeat gets through. \`GET /health\` shows how the heartbeats go, under \`heartbeat\`. The vitals service's DID must be pinned in \`heartbeat.vitals\`, as its only entry: the sidecar never asks the service who it is, and does not start without it. A did:web service also needs its key in \`trust.keys\`. A live pass that does not check out against that key is not used. The current live pass is there too, as \`livePass\`, for the agent to send with its calls. Set the interval to the vitals service's own: a longer one lets the session lapse between heartbeats. Give each sidecar its own key: two sidecars that share one key and both send heartbeats look to the vitals service like a copied key.

Each session names a session key of its own in its signed first heartbeat, with a commitment to a restart secret that no heartbeat shows. The sidecar keeps its last session and that secret in \`~/.vouch/keys/lineage\`, readable only by you. After a restart, its new session names the last one and shows the secret, so the vitals service gives it job passes at once. A copy of the key running elsewhere has neither, and when the vitals service sees two sessions of one key at once it stops job passes for that key until the owner lifts the stop.

## Observability

The sidecar writes JSON logs to stdout. For metrics, run it next to the Python verifier's Prometheus exporter. For tracing requests across services, the Go sidecar has an OpenTelemetry exporter (\`--otel-endpoint\`).

## Scaling

The sidecar keeps no state between requests. To handle more load, run more copies behind a load balancer. Each copy needs access to the same KMS key, or its own copy of the agent's key as a standby.

## The one sidecar {#sidecar-tiers}

There's one sidecar: the Go binary, \`vouch-sidecar\`. It holds the key in its own process and signs over localhost HTTP, so the model never has the key. Use the same one on a laptop and in production.

### Get it

- download it from a \`sidecar-v*\` release at https://github.com/vouch-protocol/vouch/releases: one binary per platform (Linux, macOS and Windows) and a \`SHA256SUMS\` file to check it against
- the container image, \`ghcr.io/vouch-protocol/sidecar\`
- build it from source with \`go-sidecar/build-native.sh\` (Rust, Go and a C compiler)
- or point \`VOUCH_SIDECAR_BIN\` at a binary you already have

When \`vouch sidecar\` finds no binary, it downloads the release binary for your platform and keeps it in \`~/.vouch/bin\`.

- The download must match the SHA-256 hash the package carries for that release, and the release's \`SHA256SUMS\`.
- A kept binary is checked again before each run.
- One that doesn't match is deleted, never run.

\`VOUCH_SIDECAR_NO_DOWNLOAD=1\` turns the download off.

The Python command \`vouch sidecar ...\` and the TypeScript \`vouch-sidecar-ts\` only find that binary and start it with your flags. They add no server of their own. To call a running sidecar from code, use \`vouch.servers.sidecar.SidecarClient\` in Python or \`SidecarClient\` in TypeScript.

### What it reads

A policy file. The sidecar won't start without one. It looks at \`--policy\`, then \`VOUCH_POLICY\`, then \`./vouch-policy.json\`. \`vouch policy init --signer --action ACTION\` writes one, where ACTION is what the sidecar may sign.

- \`rules\` must allow the sidecar's own DID the actions it signs, or \`signing.allowAnyAction\` must be true. A sidecar with no rules for its own DID won't start.
- \`signing\` sets \`defaultValidity\`, \`maxValidity\`, \`hybrid\` (the post-quantum proof set, on by default) and \`consent\` (\`never\`, \`first-use\` or \`always\`). A first-use approval covers one kind of request, credentials or grants, and signing page content always asks.
- \`network\` sets \`allowedOrigins\` (browser origins that may call it, including \`chrome-extension://...\` and \`moz-extension://...\` origins for the browser extension) and \`allowedHosts\`.

\`vouch onboard\` writes \`vouch-policy.json\` for you and prints the command to run, \`vouch sidecar --did <did> --policy vouch-policy.json\`.

Its flags are \`--policy\`, \`--host\`, \`--port\`, \`--did\`, \`--key\`, \`--otel-endpoint\`, \`--verbose\` and \`-s\`.

### What it serves

- \`GET /health\`: readiness, the agent DID and the last signature time
- \`GET /did\` and \`GET /.well-known/did.json\`: the sidecar's DID and its DID Document
- \`GET /pubkey\`: the public keys in Multikey form
- \`POST /sign\`: sign an intent and return a Vouch Protocol credential. It takes \`intent\` and, if you like, \`validSeconds\` (a whole number above zero), \`reputationScore\`, \`credentialStatus\` and \`parentCredential\`. Send \`parentCredential\` to sign under a grant: one grant, or a grant chain with the root first. The sidecar checks the intent against the grant the way the SDK does, and an intent outside the grant gets a 403. Any other field gets a 400 that names it
- To sign every credential under one grant, start the sidecar with \`VOUCH_GRANT=grant.json\` and leave \`parentCredential\` out. A request that brings a grant of its own is then refused. When the intent names a \`delegatee\`, the answer is the whole grant chain, ready to hand on
- \`POST /sign/hybrid\`: the same with the post-quantum proof set
- \`POST /sign/content\`: sign content for a web page or a browser extension. It exists only with \`signing.consent\` on

Every \`POST\` needs the header \`Content-Type: application/json\`. Without it the answer is 415, which keeps a web page's form posts out, and the answer's lines after the reason show a \`curl\` example with the header.

\`signing.hybrid\` is on by default, and it doesn't add a post-quantum key to an older identity. Without one the sidecar refuses to start: run \`vouch init --did <did> --add-post-quantum-key\`, or set \`"signing": {"hybrid": false}\`.

### Keys

The sidecar signs as the identity \`vouch init\` saved, or as the key \`VOUCH_KEY\` (or \`--key\`) names: a key file, \`kms:aws:<key>\`, \`kms:gcp:<key version>\`, the key inline, or \`ephemeral\`. See Managing DIDs and Keys. Each sidecar process signs as one DID.

### The media server

Media signing has its own small server, \`vouch media serve\` (port 21001). It reads the same policy file and signs with the key \`VOUCH_KEY\` names. See the Command Reference.

### One thing outside the sidecar

Heartbeat session validation runs in its own service, \`vouch vitals\`.

### Development and production

Point your client at the sidecar with one environment variable:

\`\`\`bash
export VOUCH_SIDECAR_URL=http://localhost:8877
\`\`\`

The agent code is the same on a laptop and in production. Only two things change: the DID (production agents use a real did:web on your domain) and the key (production loads it from a KMS).
`,
      },
      {
        id: 'kms-integration',
        title: 'Keys in a cloud KMS',
        summary:
          'Keep production signing keys in AWS KMS, Google Cloud KMS or a passphrase-locked file.',
        body: `
This guide helps you keep your agent's signing key in a cloud key service (a KMS). Use it in production, when the key should never sit on a disk where someone could copy it.

A KMS is like a bank's safe-deposit box that signs for you: you send it what to sign, and it sends back the signature. The key itself never leaves.

Ed25519 keys in AWS KMS and Google Cloud KMS can sign Vouch Protocol credentials. Every signature the service returns is checked against the key's public half before it's used. Without \`did\`, a cloud key signs as a \`did:key\` of its public key.

## AWS KMS

1. Create the key with key spec \`ECC_NIST_EDWARDS25519\` and key usage \`SIGN_VERIFY\`.
2. Give the caller \`kms:Sign\` and \`kms:GetPublicKey\`.
3. Install the extra with \`pip install "vouch-protocol[aws]"\` (it brings boto3).

\`\`\`python
from vouch.keys.kms import AWSKMSProvider, RotatingKeyProvider

signer = AWSKMSProvider(
  key_id="alias/vouch-agent",
  region="us-east-1",
  did="did:web:agent.example.com",
).signer()

cred = signer.sign(action="read", target="reports", resource="https://api.example.com/reports/1")

# Or let RotatingKeyProvider pick the backend by name:
provider = RotatingKeyProvider(
  backend="aws-kms",
  key_id="alias/vouch-agent-prod",
  region="us-east-1",
  did="did:web:agent.example.com",
)
signer = provider.get_signer()
\`\`\`

## Google Cloud KMS

1. Create the key with purpose \`ASYMMETRIC_SIGN\` and algorithm \`EC_SIGN_ED25519\`, and name a key version (\`.../cryptoKeyVersions/1\`).
2. Give the caller the \`roles/cloudkms.signerVerifier\` role.
3. Install the extra with \`pip install "vouch-protocol[gcp]"\` (it brings google-cloud-kms).

\`\`\`python
from vouch.keys.kms import GCPKMSProvider, RotatingKeyProvider

signer = GCPKMSProvider(
  key_name="projects/my-proj/locations/global/keyRings/vouch/cryptoKeys/agent/cryptoKeyVersions/1",
  did="did:web:agent.example.com",
).signer()

provider = RotatingKeyProvider(
  backend="gcp-kms",
  key_id="projects/my-proj/locations/global/keyRings/vouch/cryptoKeys/agent/cryptoKeyVersions/1",
  did="did:web:agent.example.com",
)
signer = provider.get_signer()
\`\`\`

## Azure Key Vault

Azure Key Vault and Azure Managed HSM don't offer Ed25519 keys, so they can't sign these credentials. \`backend="azure-kv"\` and \`AzureKeyVaultProvider\` raise \`KMSError\`, which names what to use instead: AWS KMS, Google Cloud KMS, or a passphrase-locked identity file from \`vouch init\`.

## Local file

An identity file made by \`vouch init\`, or a private JWK file:

\`\`\`python
provider = RotatingKeyProvider(
  backend="local-file",
  key_id="/etc/vouch/agent.json",
  passphrase=os.environ["VOUCH_KEY_PASSPHRASE"],
)
signer = provider.get_signer()
\`\`\`

## The sidecars

\`\`\`bash
vouch sidecar --key kms:aws:alias/vouch-agent --did did:web:agent.example.com
vouch-sidecar --key kms:gcp:projects/p/locations/global/keyRings/vouch/cryptoKeys/agent/cryptoKeyVersions/1
\`\`\`

The sidecar takes the cloud key in \`--key\` or \`VOUCH_KEY\`, written as \`kms:aws:<key>\` or \`kms:gcp:<key version>\`. (\`vouch sidecar\` passes both on to the Go binary.)

- It logs in the usual way: the AWS credential chain, or Google application default credentials.
- AWS takes its region from a key ARN, from \`AWS_REGION\` or from the AWS config file.
- The sidecar signs with the key ARN the service reports. So if someone moves an alias later, the key can't be swapped under it.
- A \`--did\` that's the did:key of a different key is refused.
- Each call to the key service has 10 seconds to answer.

If the service refuses to sign or doesn't answer in time, the sidecar answers 500 "signing failed: the cloud key service did not sign". Its log has the service's error.

A cloud key can't be used with \`signing.hybrid\`. It signs Ed25519 proofs only, so set \`"signing": {"hybrid": false}\` for it, and let verifiers set \`requirePostQuantum\` to false. \`/sign/hybrid\` with a cloud key answers 409. For post-quantum signing, use a saved identity.
`,
      },
      {
        id: 'spiffe-bridge',
        title: 'The SPIFFE bridge',
        summary:
          'Already run SPIFFE or SPIRE? Tie each agent to its workload, so a credential sent from anywhere else is refused.',
        body: `
This guide helps you link your agents to the SPIFFE identities your services already have. Use it when you run SPIFFE, SPIRE or a service mesh, and want a credential to count only when it comes from the right workload.

Many teams already give every workload an identity with SPIFFE. SPIRE, or a service mesh, hands each running service a short-lived certificate (an X.509-SVID) or token (a JWT-SVID). Services check each other with mutual TLS (mTLS), where both sides show a certificate.

That answers one question: which workload is calling me? A Vouch Protocol credential answers another: which agent signed this request, and what did it ask to do?

Put the two together and you can ask both at once. Say someone copies a credential off an agent's machine and sends it from somewhere else. Or a workload with a valid SVID sends a credential that belongs to some other agent. The SPIFFE bridge lets a server ask: did this agent sign this request, and is it coming from the workload this agent said it runs as?

## The binding

The agent signs a small credential with its own key, a \`VouchSpiffeBinding\`. It says: "I am this agent DID, and I run as this SPIFFE ID." It holds no secret and no SVID, so it's safe to publish.

Before signing, the SDK checks the SVID. It refuses one that has expired, isn't valid yet, wasn't signed by the trust bundle, or comes from the wrong trust domain. So an agent can't tie itself to an identity it doesn't hold right now.

A binding lasts one day by default, and 30 days at most. SVIDs change every hour or so, but the workload they name stays the same. So the binding names the workload, and outlives any one SVID.

\`\`\`bash
pip install "vouch-protocol[spiffe]"   # Python 3.10 or later
\`\`\`

\`\`\`python
from vouch.identity import spiffe

svid = spiffe.fetch_svid()                    # X.509-SVID from SPIFFE_ENDPOINT_SOCKET, checked
binding = spiffe.issue_binding(signer, svid)  # for a JWT-SVID: kind="jwt", audience="..."
\`\`\`

## The guard option

A server gives its guard the bindings it accepts. For each call, it also passes the SPIFFE ID of the caller on the other end of the mTLS connection (the peer), read from the peer's checked certificate:

\`\`\`python
from vouch.guard import Guard, Call
from vouch.identity import spiffe

bindings = spiffe.SpiffeBindings([binding], trust_domains=["example.org"])
guard = Guard(policy, spiffe=bindings)

peer = spiffe.peer_spiffe_id(ssl_socket.getpeercert(binary_form=True))
decision = guard.check(credential, Call("read", resource, peer_spiffe_id=peer))
\`\`\`

\`SpiffeBindings\` also takes a file name, \`"bindings.json"\`. The command \`vouch bind\` writes that file for you.

After the credential checks out, the guard looks for a valid binding, signed by the credential's issuer, that names exactly that peer. If there's none, the call is refused with \`untrusted issuer\` and one fixed detail:

| Detail | Meaning |
|---|---|
| \`no SPIFFE ID from the mTLS peer\` | the call came without a peer identity |
| \`this server does not check which workspace a call comes from\` | the server reads the peer, but its guard was given no bindings |
| \`the mTLS peer SPIFFE ID is malformed\` | the peer's ID is not a valid workload SPIFFE ID |
| \`the mTLS peer trust domain is not accepted\` | the peer is outside the trust domains you listed |
| \`no SPIFFE binding for this issuer\` | no binding names this agent |
| \`the SPIFFE binding did not verify\` | this agent's bindings have expired or are not signed with its key, or a presented one is forged |
| \`the mTLS peer SPIFFE ID does not match the binding\` | the agent is bound, but to another workload |

Things to know:

- The option is off unless you give it.
- A refused call doesn't use the credential up.
- \`SpiffeBindings\` checks every binding when you load it, and doesn't start with a forged one. For an agent at a domain (a did:web), the signature is checked when that agent calls, and a forged one is refused then. The log names it.
- To let callers send their binding with the call, set \`accept_presented=True\` and pass \`Call(spiffe_binding=...)\`. Each binding sent this way is fully checked on that call.
- A binding carries two signatures, Ed25519 and ML-DSA, by default. When post-quantum is asked of the agent (the default, or that proof on its call was checked, or you pinned its ML-DSA key), a binding counts only with both, loaded or sent with the call. Under a job card whose owner you pinned with both keys, an agent whose ML-DSA key the guard does not know is checked on Ed25519, its call and its binding alike. Pin a did:key's ML-DSA key in \`trust.keys\`. For the Ed25519 signature alone, sign with \`post_quantum=False\` or \`vouch bind --no-post-quantum\`.

TLS still does its job: it checks the peer's certificate against the SPIFFE trust bundle. The bridge reads the SPIFFE ID from that certificate and adds the agent check on top.

## In Go

The sidecar's \`spiffe\` package does the same with go-spiffe. A binding made in Python is byte for byte the one Go makes from the same inputs:

\`\`\`go
facts, err := spiffe.FetchX509(ctx, "", time.Now())
binding, err := spiffe.IssueBinding(did, did+"#key-1", key, facts, spiffe.IssueOptions{})

check, err := spiffe.NewBindings(bindings, spiffe.BindingsOptions{TrustDomains: []string{"example.org"}})
guard, err := loaded.Guard(signer.WithGuardPeerCheck(check))   // loaded: a policy.Load result
peer, err := spiffe.PeerID(tlsConn.ConnectionState(), nil, time.Now())
decision := guard.Check(credential, signer.GuardCall{Action: "read", Resource: r, PeerSpiffeID: peer})
\`\`\`

## Let the adapter read the peer

In place of passing the peer by hand, you can ask the MCP guard or the HTTP guard to read it from the TLS connection. It's off unless you turn it on, and the rules are the same in every language:

- The certificate comes from the TLS connection, never from a header such as \`X-Forwarded-Client-Cert\`.
- The certificate itself (the leaf) has exactly one URI SAN, which is a workload SPIFFE ID. It isn't a CA, and its key usage allows digitalSignature.
- It chains to an authority of the trust domain its own ID names. So a certificate authority from another domain can't make IDs for yours. You give the adapter the trust bundle of each domain you accept. With no bundle, it refuses to build.

When a rule fails, the call has no peer identity, and the guard refuses it with \`no SPIFFE ID from the mTLS peer\`.

\`\`\`python
from vouch.guard.fastapi import RouteGuard
from vouch.identity import spiffe

route_guard = RouteGuard(guard, peer_certificate=spiffe.PeerCertificate({"example.org": "workspaces-ca.pem"}))
\`\`\`

The guard needs \`spiffe=\` as well, as above. Without it there is nothing to check, so the server doesn't start, and the error shows the line to add.

In Go and in TypeScript:

\`\`\`go
reader, err := spiffe.NewPeerReader(spiffe.PeerOptions{TrustDomains: []string{"example.org"}, Bundles: bundles})
call := reader.CallFromRequest(r, signer.GuardCall{Action: "read", Resource: resource})
\`\`\`

\`\`\`ts
const peer = new PeerSpiffe({ bundles: { 'example.org': 'workspaces-ca.pem' } });
await checkRequest(guard, request, { action: 'read', peerCertificate: { socket: req.socket, peer } });
\`\`\`

## An MCP server, from start to end

**1. Say where each agent runs.** Run this where the agent's identity is, with the certificate of its workspace:

\`\`\`bash
vouch bind alice.pem --valid-for 30d
\`\`\`

It writes \`bindings.json\`. Put that file next to the server.

One file holds all your agents. For the next agent, a new key, or a binding that is about to end, copy the server's \`bindings.json\` to the folder where that agent's identity is, run \`vouch bind\` there, and put the file back. The command adds to the file and keeps the others.

**2. Say whose agents may call.** \`yourcompany.com\` is who gives your agents their grants:

\`\`\`bash
vouch policy init --root yourcompany.com
\`\`\`

If an agent has a did:key, also [pin its second key](/help/#two-keys).

**3. Write the server.** This is a whole \`server.py\`:

\`\`\`python
from vouch.guard import Guard
from vouch.guard.mcp import FastMCP
from vouch.identity import spiffe

mcp = FastMCP(
    "files",
    guard=Guard(spiffe=spiffe.SpiffeBindings("bindings.json")),
    peer_certificate=spiffe.PeerCertificate({"example.org": "workspaces-ca.pem"}),
    hostname="tools.example.org",
)

@mcp.tool(resource="reports/{path}")
def read(path: str) -> str:
    return open(f"reports/{path}").read()

app = mcp.streamable_http_app()
\`\`\`

- \`bindings.json\` is read again at every call. A new binding counts at once, and one you take out stops at once.
- \`workspaces-ca.pem\` holds the authority that signs your workspaces' certificates.
- \`hostname\` is the name your callers use. The MCP library answers only to \`localhost\` until it's told a name. For a server you already have, \`guard_server\` takes \`hostname=\` too.

**4. Start it.** Uvicorn checks the client's certificate but doesn't pass it on to your app, so add one class that does:

\`\`\`bash
uvicorn server:app --http vouch.integrations.uvicorn_tls:HTTPProtocol --ssl-keyfile server.key --ssl-certfile server.pem --ssl-ca-certs workspaces-ca.pem --ssl-cert-reqs 2
\`\`\`

- \`--ssl-keyfile\` and \`--ssl-certfile\` are your server's own key and certificate.
- \`--ssl-ca-certs\` is the authority that signs your workspaces' certificates.
- \`--ssl-cert-reqs 2\` means every client must show a certificate.

To run several workers, add \`--workers 2\` and give \`FastMCP\` \`stateless_http=True\`. Each worker is a program of its own, and a session would live in one of them only. Each one also remembers by itself which signed calls it has seen. Give them one memory in the policy, so that a signed call runs once in all of them together: \`"network": {"replayStore": "redis://localhost:6379"}\` (needs the \`redis\` extra).

Now a call signed by Alice's agent works from Alice's workspace, and is refused from any other. The [full guide](https://github.com/vouch-protocol/vouch/blob/main/docs/spiffe-bridge.md) has the agent's side too, and the same server in TypeScript.

How each language reads the certificate:

- **Go** checks the certificates the client presented against your bundle, so it works with go-spiffe's own mutual TLS server config.
- **Node.js** reads the certificate only when \`socket.authorized\` is true. Make the server with \`https.createServer({ key, cert, ca, requestCert: true })\`.
- **Python** reads the ASGI \`tls\` extension, which the class above fills in on uvicorn. Hypercorn, Daphne and Granian don't fill it in, so with them the guard sees no peer and refuses the call, until you set it from your own TLS layer or a small server hook. \`spiffe.tls_extension_from_ssl_object\` builds it from the connection: with the checked chain on Python 3.13 and later, and the leaf alone before that.

Every call is read from its own connection, so two workspaces can share one server. A call over stdio has no certificate, so a guard that checks workspaces refuses it. When something in the setup is missing, the log says once what to add.

## In TypeScript

The TypeScript SDK has the bridge too, with no new dependency. Your mesh or SPIRE agent hands the workload its certificate, and Node.js checks it during TLS. (The SDK doesn't fetch an SVID from the Workload API itself, because the SPIFFE project doesn't maintain a Node.js library for that.)

\`\`\`ts
import { Guard, SpiffeBindings, issueBinding } from '@vouch-protocol-official/sdk';

const binding = issueBinding({ did, verificationMethod: \`\${did}#key-1\`, privateKey }, 'spiffe://example.org/ns/prod/sa/agent');
const bindings = new SpiffeBindings([binding], { trustDomains: ['example.org'] });
const guard = new Guard(policy, { spiffe: bindings });
\`\`\`

Pass the peer with each call as \`peerSpiffeId\`, or let \`checkRequest\` read it from the socket. A binding made in TypeScript is byte for byte the one Python and Go make from the same inputs. The repository has a runnable example, \`packages/sdk-ts/examples/spiffe-peer-guard.ts\`.

## Rust, C++, .NET, Java and Swift

New in 5.0.0, these guards read the caller's SPIFFE ID from its certificate too. You give the guard the authorities of each trust domain you accept, and give each call the certificate chain your TLS layer checked (DER, leaf first). An ID your code passes in then does not count.

\`\`\`csharp
var guard = new Guard(policy, new GuardOptions {
    Spiffe = new SpiffeBindings(binding),
    PeerCertificate = new PeerCertificate(new Dictionary<string, string> { ["example.org"] = caPem }),
});
var decision = guard.Check(credential, new Call("read", resource) { PeerCertificate = chain });
\`\`\`

An HTTP request works the same way: put the chain on the \`HttpCall\` (\`PeerCertificate\` in .NET, \`peer_certificate\` in Rust and C++, \`peerCertificate\` in Java and Swift). In Go, set \`PeerCertificate\` on the \`HTTPGuard\` to a \`spiffe.PeerReader\`. See [A protected web endpoint](/help/#endpoint-other-languages).

A workload certificate, and each authority above it, may use ECDSA P-256 or P-384 with SHA-256 or SHA-384, RSA (PKCS #1 v1.5 or PSS) of 2048 to 16384 bits with SHA-256, SHA-384 or SHA-512, and ML-DSA-44, ML-DSA-65 and ML-DSA-87 (RFC 9881). An ML-DSA certificate marked for encryption is refused too. SPIRE's default is among them. Anything else, such as Ed25519, P-521, SHA-1 or a smaller RSA key, is refused, and the refusal names it.

The bridge relies on SPIFFE to hand each workload's SVID only to that workload. Mutual TLS relies on the same thing.
`,
      },
      {
        id: 'fenced-run',
        title: 'Fencing an agent with vouch run',
        summary:
          'Run an agent inside a fence the Linux kernel enforces, so it reaches its workspace and never your keys.',
        body: `
This guide helps you run an agent so it can only touch its own folder. Use it on Linux whenever an agent runs code on your machine.

## What it does

An agent runs code as you. Left alone, it can read anything you can read, including the private key that signs for it.

\`vouch run\` starts the agent inside a fence that the Linux kernel enforces. Think of a child gate: the agent can move around its own room, and the kernel holds the gate shut.

- The agent can reach its workspace, the system folders a program needs to start, and the paths you list.
- The kernel refuses opening, writing, renaming and removing any other file, for the agent and for every process it starts.

The Vouch Protocol key store is always outside the fence. The sidecar keeps the key out of the model's context, and the fence keeps it out of the agent's reach on disk.

It needs Linux 5.13 or newer with Landlock (the kernel's built-in fence) turned on. You don't need administrator rights.

## Run an agent in the fence

\`\`\`bash
cd my-agent-project
vouch run -- python agent.py
\`\`\`

Everything after \`--\` is the command. The current folder becomes the workspace.

To see the fence without running anything:

\`\`\`bash
vouch run --plan -- python agent.py
\`\`\`

## What the agent can reach

- The workspace (\`--workspace DIR\`, default: the current folder): full access
- System runtime folders such as \`/usr\`, \`/bin\` and \`/lib\`: read and execute
- A few system files a program needs to start and resolve names, such as \`/etc/ssl\` and \`/etc/resolv.conf\`
- A private temporary folder, set as \`TMPDIR\` and removed when the agent exits
- Paths you add with \`--ro\` (read), \`--rx\` (read and execute) or \`--rw\` (read and change)

Before the agent starts:

- \`VOUCH_*\` environment variables that carry key material are removed.
- File handles it would inherit are closed.
- A fence that would contain the key store is refused, so \`--workspace ~\` stops with an error.

## What else is refused

A small filter on system calls refuses what Landlock doesn't check:

- changing a file's owner or extended attributes (and io_uring)
- btrfs and bcachefs subvolume commands
- fscrypt key changes
- file controls that change a file through a read-only handle
- System V IPC and POSIX message queues
- the kernel keyring
- signal-driven I/O, through which the kernel would signal any process the agent names

32-bit programs don't run inside the fence.

**Processes.** Each run has its own supervisor process. It starts the agent, and when the agent ends, it stops everything the agent left running, and nothing else. Where Linux lets an ordinary user do so, the agent also gets its own set of process numbers (a PID namespace), so it can't even name \`vouch run\` or any other process of yours. The report then says \`processIsolation\`. Either way, it can't change another process's limits, priority or scheduling.

**Your terminal.** The agent never gets your terminal.

- If one of its standard streams is a terminal, it gets a terminal of its own. \`vouch run\` owns it and closes it when the agent ends, so nothing the agent started can read what you type afterwards.
- In the background, or with input from elsewhere, it gets output only, and \`/dev/null\` for input.
- Only what draws on the screen reaches you: text, colours, cursor movement, erasing and scrolling, the alternate screen that vim and less use, bracketed paste, and links to web addresses. (The text a link shows can differ from where it goes, so check the address before opening it.)
- Everything else is removed, such as setting your clipboard or window title, or asking the terminal to answer.
- Anything the agent leaves switched on (the alternate screen, a hidden cursor, colours) is switched back when it ends.

**Local services** stay closed by default on x86-64 and 64-bit Arm. On other machines, \`vouch run\` asks for \`--allow-local-services\`.

- The agent can make no Unix sockets other than connected pairs, and gets none handed in on its standard streams.
- \`SSH_AUTH_SOCK\`, \`DBUS_SESSION_BUS_ADDRESS\` and \`GPG_AGENT_INFO\` are removed from its environment. The session bus, or an SSH or GPG agent, could otherwise act for it outside the fence.
- \`--allow-local-services\` opens them for an agent you trust with them.

On Linux 6.12 and newer, the fence also keeps signals inside it.

## What stays open

- **The network.** The agent can connect to any host and port, including services on this machine that listen on a TCP port.
- **File permission bits and times** of any file the agent can name, inside the fence or not. Build tools, git and archivers need them.
- **What files look like from outside:** the size, times, owner and link targets of a path the agent names, and the names of files changing in a folder it watches with inotify.
- **The workspace's git files.** Git runs commands named in a repository's files the next time you use it there, outside the fence. So when the agent ends, \`vouch run\` stops any process the agent left running, then tells you if the agent changed any of them: its git folders, \`.gitmodules\`, and the hooks folder and included files its configuration names in the workspace. The report lists them as \`gitChanged\`. If the check can't finish, \`vouch run\` tells you to treat them as changed.

Some tips:

- An environment variable that points outside the fence, such as \`PYTHONPATH\` naming a source checkout, makes the programs that follow it fail. Unset it for the agent, or add the folder with \`--rx\`.
- Git reads your \`~/.gitconfig\`, which is outside the fence. Set \`GIT_CONFIG_GLOBAL=/dev/null\` for the agent, or add \`--ro ~/.gitconfig\`.
- Python's \`multiprocessing\` Manager and \`forkserver\` start method need Unix sockets. Use \`multiprocessing.set_start_method("fork")\` or \`--allow-local-services\`.

## Toolchains in your home folder

If Python or Node lives outside the system folders, give it read and execute access:

\`\`\`bash
vouch run --rx ~/miniconda3 -- python agent.py
\`\`\`

If the program is outside the fence, \`vouch run\` stops before starting it, and names the folder to add.

## Keep a record

\`--report FILE\` writes a JSON record of the fence when the agent starts, and adds the exit code when it ends. Put the file outside every path the agent can write, so the agent can't change its own record.

## With the sidecar

Run the sidecar outside the fence as usual. The agent calls it to sign, and the key file stays out of the agent's reach.

## Other systems

Where the kernel can't enforce the fence, \`vouch run\` stops with exit code 125. \`--allow-unfenced\` runs the command anyway, and the report then says \`"fenced": false\`.

## Kernel enforcement from a grant

The fence above is a list the agent applies to itself. A signed grant can add a second layer, which the kernel enforces from outside the agent's group of processes. A small helper program, \`vouch-ebpf\`, loads these checks into the kernel.

\`\`\`bash
vouch run --grant ~/grants/agent.json --grant-issuer did:key:z6Mk... \\
  --audit ~/agent-logs/run-1.jsonl -- python agent.py
\`\`\`

The grant lists what the agent may do in its \`kernelScope\`:

\`\`\`json
"kernelScope": [
  {"kind": "file", "path": "/srv/project", "ops": ["read", "write"]},
  {"kind": "connect", "host": "api.example.com", "port": 443},
  {"kind": "icmp", "host": "192.0.2.10"}
]
\`\`\`

- A \`file\` entry covers the path and everything under it.
- A \`connect\` entry allows one host and port.
- An \`icmp\` entry allows ping to one host.

Anything not listed is refused. That covers every file open, create, remove and rename, every outgoing connection, and every packet the agent's sockets send, checked by where it's going (address and port). The agent also can't signal or trace a process outside its own group.

## Rules for running with a grant

- \`--grant-issuer DID\` names who must have issued the root grant, and it's required. \`--grant-any-issuer\` accepts any issuer, for a grant you signed for that one run.
- A grant file the agent could write to is refused. That means a file in the workspace, in a \`--rw\` path, in a path the grant itself lets it write, or behind a symbolic link or bind mount into one of them. A grant file with a second hard link is refused too.
- \`--audit FILE\` writes each allow and deny decision as one line of JSON.
- A grant chain becomes nested control groups. Each grant can only narrow the one above it, and the kernel checks every level.
- \`vouch run\` stops if the kernel can't enforce both the file and the connection rules, if the agent would run as root, or if a grant has been revoked. \`--kernel-optional\`, \`--allow-privileged-agent\` and \`--grant-offline\` turn those checks off, and the report says so.
- If the helper stops, \`vouch run\` ends all of the agent's processes at once.

## Two of three, never all three

An agent that holds private data, reads content you do not control, and can send data out can be talked into leaking. So a grant entry can carry labels, and the kernel keeps count:

\`\`\`json
"kernelScope": [
  {"kind": "file", "path": "/srv/customers", "ops": ["read"], "labels": ["private_data"]},
  {"kind": "file", "path": "/srv/work", "ops": ["read", "write"], "labels": []},
  {"kind": "connect", "host": "api.example.com", "port": 443}
]
\`\`\`

- The labels are \`private_data\`, \`untrusted_input\` and \`exfiltration\`, the same names \`vouch trifecta\` uses.
- Any two pass in one run. The step that would add the third is refused, and \`vouch run\` says which label it was and what to change: drop the label, or split the job into two runs.
- A \`connect\` or \`icmp\` entry without labels counts as \`exfiltration\` and \`untrusted_input\`. A host name and port 53 must keep both.
- Once any entry has labels, every entry that allows write must list its labels too (\`[]\` for none).
- No link may be made in a labeled place. No link, folder or file with a second name (a hard link) may be moved into or within one, so copy it in instead. A labeled folder that already holds a file with a second name is refused before the agent starts, and the message gives the command that fixes it. So is one with a mount that shows it at a second path, when the grant reaches that path with fewer labels. A link that leads out only gets a warning, since what is read through it counts the labels of where it leads, so a Python \`.venv\` link is fine. A program that saves a labeled file by writing a copy and renaming it over the old one is refused, so it has to write in place.
- The agent's input and output count first: a terminal counts as nothing, a pipe or socket counts. A file, folder or device handed in, as in \`vouch run ... < customers.csv\`, also counts the labels the grant gives its path, and one that can't be tied to one path (deleted, or with a second name), or that the grant doesn't reach, counts as private_data. A shell here-string (\`<<<\`) often comes in as a deleted file, so it counts as private_data too; \`vouch run\` says so, and \`--breaker-start\` says what it really carries. \`vouch run\` names each stream and what it counted. \`--breaker-start none\` says they carry nothing, and \`--breaker-start untrusted_input,exfiltration\` is right when a program drives the terminal. Environment variables are never counted, so keep secrets out of them.
- File labels need BPF LSM. Without it \`vouch run\` refuses to start, or runs with the count off under \`--kernel-optional\`.
- The report's \`kernel.breaker\` gives \`state\`, \`start\` and \`trips\`.

Try it in your browser at [vouch-protocol.org/demos/trifecta/](/demos/trifecta/).

The full guide is [docs/fenced-run.md](https://github.com/vouch-protocol/vouch/blob/main/docs/fenced-run.md).
`,
      },
      {
        id: 'metrics-and-observability',
        title: 'Metrics and observability',
        summary:
          'See what Vouch Protocol sends to Prometheus and OpenTelemetry, and what to set alerts on.',
        body: `
This guide helps you watch Vouch Protocol in production. Use it when you want dashboards, traces of refused calls, or alerts when something goes wrong.

## Prometheus metrics

\`vouch.tools.metrics\` (install with \`pip install "vouch-protocol[metrics]"\`) exposes:

\`\`\`
vouch_signatures_total                   counter
vouch_verifications_total                counter    labels: status, cached
vouch_verification_duration_seconds      histogram
vouch_did_resolution_duration_seconds    histogram
vouch_cache_hit_ratio                    gauge
vouch_replays_blocked_total              counter
vouch_rate_limit_exceeded_total          counter
\`\`\`

Serve the exporter at \`/metrics\` on your verifier service.

## OpenTelemetry traces {#opentelemetry}

When an agent's call is refused, the first question is usually "why, and where?" A trace answers that. It shows the signing, the checking and the guard's decision as steps of the same request, with the reason for any refusal.

The spans are off until you turn them on. In Python (3.10 or later):

\`\`\`bash
pip install "vouch-protocol[tracing]"
\`\`\`

\`\`\`python
import vouch.telemetry
vouch.telemetry.enable()                          # the global tracer provider
vouch.telemetry.enable(tracer_provider=provider)  # or your own
\`\`\`

In TypeScript, hand the SDK your own tracer. It imports nothing from OpenTelemetry:

\`\`\`typescript
import { trace } from '@opentelemetry/api';
import { enableTelemetry } from '@vouch-protocol-official/sdk';

enableTelemetry(trace.getTracer('my-service'));
\`\`\`

The Go sidecar sends one span per signing request when you set \`--otel-endpoint\` (or \`OTEL_EXPORTER_OTLP_ENDPOINT\`), with the same attribute names.

| Span | When |
|---|---|
| \`vouch.sign\` | a credential is issued |
| \`vouch.delegate\` | a grant is issued |
| \`vouch.verify\` | a credential is verified |
| \`vouch.guard\` | a guard decides a call (it checks the credential in this one span) |
| \`vouch.heartbeat\` | a vitals service checks one heartbeat (Python) |
| \`vouch.live_pass.verify\` | a live pass is checked |

A span carries what you need to read a decision:

- \`vouch.operation\`
- \`vouch.did\` (for an allowed call)
- \`vouch.intent.action\`
- \`vouch.credential.id\`
- \`vouch.proof\`
- \`vouch.decision\` (\`allow\` or \`refuse\`)
- for a refusal, \`vouch.refusal.reason\`, and \`vouch.refusal.detail\` when it's one of the fixed ones

Each span that makes a decision also gets a \`vouch.decision\` event.

### What a trace never carries

Traces often go to shared systems that keep them for a long time. So a span never carries the call's arguments, the intent's resource, keys, proof values, or anything fetched from the network.

A refusal reason is cut down to its fixed words:

- A DID inside it becomes \`<did>\`.
- Anything in brackets, or after a reason code's colon, is dropped. So \`live_pass_unverified:no vitals service key supplied\` becomes \`live_pass_unverified\`.
- An action name that isn't plain printable text of 160 characters or fewer becomes \`<action>\`.

Traces never show text a caller chose on a refused call. The caller picks the tool name and may write anything there, a DID included. So on a refused call:

- The action is always \`<action>\`.
- The issuer is left off. Before checking, it's only a claim, and anyone can claim anything.
- The credential id and the session id are left off.

The guard's log line keeps to the same rule. A refused line shows a short digest of the issuer, the tool name and the resource, such as \`sha256:c9f8123bd2726fc2\` for \`read_file\`, and its detail in fixed words. An issuer your policy names is shown as written. So to find refusals for one tool, search for its digest: \`printf '%s' 'read_file' | sha256sum | cut -c1-16\`.

A refusal doesn't mark the span as an error. Refusing is the protocol doing its job. Only an operation that failed gets error status: one that raised in Python or TypeScript, or a Go sidecar signing that failed with status 500 or above. The Go sidecar's span also carries the refusal reason in fixed words.

### Seeing refusals from partners you know {#opentelemetry-refused-issuers}

Sometimes you do want to know who was refused. Say a partner's agent starts failing after they rotate a key. Name the partners you care about:

\`\`\`python
vouch.telemetry.enable(
    tracer_provider=provider,
    record_refused_issuers=["did:web:partner.example.com"],
)
\`\`\`

\`\`\`typescript
enableTelemetry(trace.getTracer('my-service'), {
  recordRefusedIssuers: ['did:web:partner.example.com'],
});
\`\`\`

When the guard refuses a credential whose claimed issuer is exactly one of those DIDs, the span carries it as \`vouch.refusal.issuer\`. Any other refused issuer is still left off, so a stranger can't get their text into your traces by claiming a DID.

- The match is exact, with no prefixes or patterns.
- It's off by default.
- Each call to \`enable\` replaces the list, and turning telemetry off forgets it.

The DID is still only a claim. So read the attribute as "a credential claiming to be this partner was refused".

## What to alert on

- The share of \`vouch_verifications_total\` with a failed \`status\` rising over a 5-minute window
- \`vouch_verification_duration_seconds\` p99 going over your target (50ms with caching is typical)
- \`vouch_replays_blocked_total\` going up: someone is sending a credential again
- \`vouch_rate_limit_exceeded_total\` going up: a caller is past its limit, or something is looping

## Spans in more languages {#spans-languages}

Every language gives a \`vouch.delegate\` span when an agent hands on a permission, and every language but Rust gives a \`vouch.live_pass.verify\` span when it checks a live pass. A \`vouch.sign\` span covers signing with options, under \`VOUCH_GRANT\`, with a key held elsewhere, and for an MCP call. Each guard can send a span for each decision too. You give it your tracer: Python \`vouch.telemetry.enable\`, TypeScript \`enableTelemetry\`, Go \`signer.EnableTelemetry\`, Rust \`GuardOptions::on_span\`, C++ and .NET \`GuardOptions\`, Java \`Guard.Options.onSpan\`.

New in 5.0.0: these spans outside Python, TypeScript and Go.
`,
      },
      {
        id: 'versions-and-upgrades',
        title: 'Versions and upgrades',
        summary:
          'What the three version numbers mean, and how to upgrade safely.',
        aliases: ['versions', 'semver', 'upgrading'],
        body: `
This guide helps you read a version number and decide how careful to be with an upgrade. Read it before you move to a new release, or when you set up version pins.

## Three numbers, read from the right

Every Vouch Protocol package has a version like \`4.4.0\`.

| Change | Example | What it means for you |
| --- | --- | --- |
| Last number | 4.4.0 to 4.4.1 | Bug fixes only. Same features, same output. Take it at once. |
| Middle number | 4.3 to 4.4 | Something new: a flag, a check, or a change in what signatures look like. It can also tighten a security check on purpose. Read the release notes first. |
| First number | 4 to 5 | The everyday parts changed shape: how you sign, verify or name keys. Plan the upgrade and test it. |

## What to read before a middle-number upgrade

The [CHANGELOG](https://github.com/vouch-protocol/vouch/blob/main/CHANGELOG.md) has three parts to check:

- **Upgrading**: what to look through first. In 4.4, for example, a policy with \`network.allowedHosts\` must list every name your callers use, because a Python MCP server now answers only to those and to \`localhost\`.
- **Changed**: what works in another way. In 4.4, for example, \`vouch trust\` changes the \`vouch-policy.json\` in your folder when there is one.
- **Security-relevant behaviour**: what is now refused because it was made the weaker way. In 4.4, for example, an action under a grant with a spending limit must say what it spends.

Credentials and grants signed on 4.3 still verify on 4.4. Look at three things first:

- **A status list** may need a new signature.
- **A grant you signed with two keys** may need one too. The CHANGELOG shows how for both.
- **Under a spending limit**, each action must now say what it spends.

## Why 4.4 and not 5.0 or 4.3.1

4.4 adds new commands, such as \`vouch revoke\` and \`vouch connect\`, and makes some checks stricter. So it isn't a bug-fix release (4.3.1).

Signing, verifying and naming keys work the same way, so it isn't a 5.0 either.

## Each package has its own number

The Python package, the Rust core, the .NET, JVM and Swift wrappers, the TypeScript SDK, the WebAssembly build and the Go sidecar each carry their own version. Only a package that changed gets a new number. For example, 5.0.0 shipped as Python 5.0.0, TypeScript SDK 6.0.0 and Go sidecar 1.0.0, and 4.4 shipped as Python 4.4.0, TypeScript SDK 5.4.0 and sidecar 0.8.0.

## How to pin

Pin to the middle number and let bug fixes in:

\`\`\`bash
pip install "vouch-protocol~=5.0.0"
npm install @vouch-protocol-official/sdk@~6.0.0
\`\`\`

\`~=5.0.0\` (pip) accepts 5.0.1, 5.0.2 and later 5.0 releases. \`~6.0.0\` (npm) accepts 6.0.1, 6.0.2 and later 6.0 releases. Both wait for you to choose the next middle number.

## Upgrade verifiers first

Upgrade the services that check credentials before the ones that sign. A 4.3 server accepts calls and grants signed on 4.4. If that server asks for a post-quantum signature, sign your status list with \`post_quantum=True\`.

A 4.3 server doesn't read the list that \`vouch revoke\` writes, so upgrade your servers before you count on it.
`,
      },
    ],
  },
  {
    id: 'revocation-and-live-trust',
    title: 'Revocation and live trust',
    aliases: ['state-verifiability'],
    description:
      'Take back one credential or a whole agent, and try it on a live test registry. Then keep trust fresh with heartbeats, which stop working when an agent goes quiet or loses its authority. This applies where your guard requires a live pass.',
    articles: [
      {
        id: 'stop-an-agent',
        title: 'Stopping an agent or a grant',
        summary:
          'One command stops an agent at your server from its next call on, or takes back a grant everywhere.',
        body: `
This guide shows how to stop an agent you no longer trust, or take back one permission you gave. It is one command, \`vouch revoke\`.

## Stop an agent at your server

Run this in the folder that holds your server's \`vouch-policy.json\`:

\`\`\`bash
vouch revoke did:key:z6Mk...
\`\`\`

From the next call on, your server refuses every call that agent signs, and every call under a grant it gave or was given. You don't restart anything.

To stop one grant and leave the agent alone, name the file the grant is in. Every grant made from it stops too:

\`\`\`bash
vouch revoke grant.json
\`\`\`

See who is stopped:

\`\`\`bash
vouch revoke
\`\`\`

And let someone in again:

\`\`\`bash
vouch revoke --undo did:key:z6Mk...
\`\`\`

The [stop an agent demo](/demos/stop-an-agent/) shows this step by step in your browser. To do the same on your own machine, install with \`pip install vouch-protocol\`, then run these commands in a terminal. It's [examples/demos/stop-an-agent.sh](https://github.com/vouch-protocol/vouch/blob/main/examples/demos/stop-an-agent.sh), which runs on every change to the repo.

{{demo-snippet:stop-an-agent}}

## From code (new in 5.0.0)

You can do the same from Python, on the server you own:

\`\`\`python
from pathlib import Path

import json
from vouch import AgentIdentity, Guard

# A grant to stop. The policy pins both keys of whoever issued it.
owner, helper = AgentIdentity(persist=False), AgentIdentity(persist=False)
json.dump(owner.delegate(action="read", target="crm", resource="customers/42", to=helper.did),
          open("grant.json", "w"))
json.dump({"version": 1, "target": "crm", "trust": {"roots": [owner.did], "keys": {owner.did: {
    "ed25519": owner.signer.get_public_key_multikey(),
    "mldsa": owner.signer.public_key_mldsa_multikey(),
}}}, "rules": [{"did": "*", "allow": [{"action": "read", "resource": "customers/**"}]}]},
    open("vouch-policy.json", "w"))

guard = Guard("vouch-policy.json")
guard.revoke("did:key:z6Mk...")    # stop this agent, and everything under it
guard.revoke(Path("grant.json"))   # or stop one grant (the object, or its file as a Path)
guard.unrevoke("did:key:z6Mk...")  # let it in again
guard.revoked()                    # who is stopped now
\`\`\`

A script with no guard uses \`vouch.policy.revoke(what, policy="vouch-policy.json")\`, \`vouch.policy.unrevoke(...)\` and \`vouch.policy.revoked(policy=...)\`.

- **Text is always an agent's DID.** A grant's file is given as a path, such as \`Path("grant.json")\`, so a file can never stand in for an agent.
- **It is the same list.** These calls change the file \`vouch revoke\` keeps. Every guard reads it again on each call, so the change counts from the next call on, in every process.
- **Each answer says what it did:** what was stopped, the list file, whether it changed, and the call that undoes it. \`print(result)\` shows what the terminal would say.
- **A guard whose policy you gave in code** has no list, and says so. Give it the policy as a file, or name a list with \`checks.revokedList\`.
- **Only the server's owner can do this.** No MCP tool, sidecar route or remote call reaches it, so an agent can't let itself back in. Only the user who owns the list file can change it.
- **A grant you gave with \`--status-list\`** is taken back on every server with \`vouch revoke grant.json\` on the computer that gave it, as below.

The other SDKs use the same three names: TypeScript (in Node), Go, Rust, C++, .NET, Java and Swift.

## Take back a grant on every server

A grant can be used at many servers. To stop it at all of them, give it a place in a list on your own website when you make it:

\`\`\`bash
vouch delegate --to did:key:z6Mk... --action read --resource reports --status-list https://yourcompany.com/status/agents.json --out grant.json
\`\`\`

The command makes the list and signs it, and tells you which file to put on your web server. Do that before the agent uses the grant.

To take the grant back, run this on the same computer:

\`\`\`bash
vouch revoke grant.json
\`\`\`

Then put the file it names on your web server again. Every server that checks the grant reads the list there. They look again after five minutes at most. To see whether the list on your website has it, run the same command again.

\`vouch revoke did:key:z6Mk...\` takes back every grant you gave that agent this way.

## Good to know

- **The first \`vouch revoke\` makes the list.** It prints the file it made and where it is. If you had a revoked list before, keep using it with \`vouch revoke --list OLD-LIST.json\`, where \`OLD-LIST.json\` is that list. The new entry moves into it.
- **The list at your server** is a small file next to the policy, \`vouch-revoked.json\`. The guards in Python, TypeScript and Go read it at each call, and so do the sidecar and the MCP signer.
- **If that file goes missing or is damaged**, your server refuses every call until it is back. That way nobody gets in again by accident.
- **Several servers, one list:** in the folder of the first server's policy, run \`vouch revoke --list /srv/vouch/vouch-revoked.json --new-list\`. That makes the file. For each other server, run it in that server's folder, without \`--new-list\`. Then start each of these servers again, once, the first one too. The command takes over whoever is stopped now, and writes the file's path in the policy, as \`checks.revokedList\`. Whoever is stopped at one of the servers is then stopped at all of them. The servers must run as one user, or root must own the list and every policy.
- **In a container,** mount the folder your policy is in, not the file alone: \`-v "$PWD:/policy:ro" -e VOUCH_POLICY=/policy/vouch-policy.json\`. Then run \`vouch revoke\` in that folder, outside the container. In Kubernetes, put both files in the ConfigMap.
- **If each release gets a new folder,** keep the list outside it, with the same command, and \`--new-list\` the first time. Then put the line it wrote, \`checks.revokedList\`, in the policy in your repository too. A release whose policy doesn't have that line doesn't read the list, and lets in everybody on it.
- **A list outside the policy's folder, and a container:** mount its folder too, at the same path: \`-v /srv/vouch:/srv/vouch:ro\`.
- **A policy you wrote in code** has no folder, so it has no list. Save it as \`vouch-policy.json\`, or give it in \`checks.revokedList\` the full path of a list that another server keeps.
- **A call your server already let through** runs to its end. The next one is refused.
- **A heartbeat vitals service** can be stopped in the same way. Your server then takes no live pass from it.
- **An escrow** can be stopped too. The intent seals it witnessed then no longer count. Use the \`did:key\` of its key: that works under any name it takes.
- **An authority** can be stopped too. What it says about an agent then no longer counts, and neither does what it said before. If only that authority had suspended an agent, or ended its grants, stop that agent yourself.
- **Upgrade your servers to 4.4 first,** and a sidecar to 0.8.0. An older one doesn't read \`vouch-revoked.json\`, and doesn't start when its policy has \`checks.revokedList\`.
- **The list on your website** is good for 30 days. \`vouch revoke --refresh\` signs it again. After 30 days, servers refuse the grants in it until they find a fresh one. A rule with the tier \`sensitive\` wants a list signed in the last day, and \`critical\` in the last hour.
- **What you take back on your website stays taken back.** For a new start, give the agent a new grant.
- **If you put your \`~/.vouch\` folder back from a backup,** run \`vouch revoke --refresh\`. It reads the list on your website first, so whoever that list stops stays stopped. A policy in that folder has a list of its own next to it: stop again whoever you stopped there after the backup.
- **Servers in Go** need a function that fetches the list: \`signer.WithGuardStatusFetcher(fetch)\`. Without one, they refuse a grant that names a list. Python and TypeScript servers fetch it by themselves.
`,
      },
      {
        id: 'credential-status',
        title: 'Revoking one credential',
        summary:
          'Cancel or pause one credential and leave the rest alone, then try it on a live test registry.',
        body: `
This guide helps you take back one credential your agent signed, while everything else it signed stays good. Use it when a single action was a mistake, or needs to be paused for a while.

## What this gives you

Think of a shop that cancels one gift card. The other cards it sold still work.

A status list does the same for credentials. It's a long row of on/off slots that the issuer publishes. Each credential points at one slot. Turn the slot on, and verifiers refuse that one credential. The standard is called BitstringStatusList (\`vc-bitstring-status-list\`).

You can **revoke** a credential (cancel it for good) or **suspend** it (pause it). Other credentials from the same DID aren't touched.

Vouch Protocol ships it in three languages:

- Python: \`vouch.status.list\` (with \`vouch.net.fetch\` for fetching a list)
- TypeScript: \`@vouch-protocol-official/sdk\` exports \`StatusList\`, \`buildStatusListCredential\`, \`buildStatusListEntry\`, \`verifyStatus\`
- Go: \`go-sidecar/signer\` exports \`StatusList\`, \`BuildStatusListCredential\`, \`BuildStatusListEntry\`, \`VerifyStatus\`

All three write the list the same way, and share one test file at \`test-vectors/bitstring-status-list/\`.

## Issuer flow

The issuer keeps one \`StatusList\` per purpose: usually one for revoking, and maybe one for suspending.

1. Each new credential gets the next free slot (its index) in the list.
2. To revoke it, the issuer turns that slot on.
3. The issuer signs the list again (a \`BitstringStatusListCredential\`) and publishes it at the same URL as before.

\`\`\`python
from vouch import Signer, StatusList, generate_identity
from vouch.status.list import FilesystemStatusListStore, build_status_list_entry

# Load or create the status list. Persisted state survives restarts.
store = FilesystemStatusListStore("status-1.json")  # any folder your service can write to
try:
  status_list = store.load()
except FileNotFoundError:
  status_list = StatusList(status_list_id="https://issuer.example/status/1")

keys = generate_identity("issuer.example")
signer = Signer.from_keypair(keys)   # carries both keys

# ---- Issue a credential with a credentialStatus entry ----
index = status_list.allocate_index()
store.save(status_list) # persist the new cursor

# Pass the status entry to sign so the proof covers it.
signed_credential = signer.sign(
  intent={"action": "submit_claim", "target": "claim:HC-001",
      "resource": "https://insurance.example/claims/HC-001"},
  credential_status=build_status_list_entry(
    status_list_credential="https://issuer.example/status/1",
    status_list_index=index,
  ),
)

# ---- Later, revoke that credential ----
status_list.revoke(index)
store.save(status_list)

# Sign the list as the issuer and republish it at its stable URL.
published = signer.sign_status_list(status_list)
\`\`\`

New in 5.0.0: if your key is in a key file, load it with \`Signer(private_key=Path("agent.key.json"))\` (\`from pathlib import Path\`). The file names the DID. See [Load the key file into the signer](/help/#load-key-file), which also covers the other SDKs.

\`sign_status_list\` takes a few options:

- \`valid_seconds\`: how long the signed list is good for (30 days by default).
- \`valid_from\`: when it starts.
- \`credential_id\`: the list's own id (its URL by default).
- The list carries both proofs by default. Pass \`post_quantum=False\` only for an issuer that signs with Ed25519 alone.

The list and the grants of one issuer always use the same form of proof.

\`vouch.verify\` and \`check_credential_status\` accept the result.

The list must be signed by the same issuer as the credentials, with an \`assertionMethod\` key. Verifiers refuse an unsigned list.

## Verifier flow

Verifiers check \`credentialStatus\` by default. There's nothing extra to call:

\`\`\`python
import vouch

ok, passport = vouch.verify(signed_credential, public_key=signer.get_public_key_jwk(),
                            mldsa_public_key=signer.public_key_mldsa())
\`\`\`

For each status entry, the verifier:

1. Fetches the list: https only, no redirects, with a size cap and a deadline.
2. Checks the list's proof with an \`assertionMethod\` key of the credential's issuer.
3. Checks that the list's issuer is the credential's issuer, and that the list is current.
4. Applies the strict profile.
5. Reads the slot.

If the slot is on, the credential is refused with \`revoked\` or \`suspended\`. If the list can't be fetched or checked, it's refused with \`status_unavailable\`. \`check_status=False\` turns the check off.

Lists are cached for 300 seconds, and never past the list's own \`validUntil\`. To change that, use \`StatusListFetcher(cache_ttl_seconds=...)\` and pass it as \`status_fetch=fetcher.get\`. \`fetcher.get(url, force_refresh=True)\` fetches a fresh copy.

## Why you must save the list

\`StatusList\` remembers two things:

- **The slots**: which ones are on.
- **The next free slot** (\`next_index\`).

You can rebuild the slots from the published \`encodedList\`. You can't rebuild the next free slot. If the issuer restarts without saving it, it hands out slots that are already in use, and quietly undoes earlier revocations.

\`to_state_dict()\` gives you both, as JSON you can save:

\`\`\`json
{
 "version": 1,
 "status_list_id": "https://issuer.example/status/1",
 "status_purpose": "revocation",
 "length": 131072,
 "next_index": 1024,
 "encoded_list": "uH4sIAAAAAAAC_-3Z..."
}
\`\`\`

\`FilesystemStatusListStore\` saves it to a file safely: it writes a temp file, then renames it. In production you can keep the same JSON anywhere:

- Redis: \`SET status:1 <state-json>\`
- Postgres: one row, \`UPDATE\` under \`SELECT FOR UPDATE\`
- S3: with ETag checks, so two writers can't overwrite each other

## TypeScript and Go

The TypeScript and Go calls match Python:

\`\`\`typescript
import {
  StatusList, buildStatusListCredential, buildStatusListEntry,
  verifyStatus, buildVouchCredential,
} from '@vouch-protocol-official/sdk';

const statusList = new StatusList({ statusListId: 'https://issuer.example/status/1' });
const index = statusList.allocateIndex();

const credential = buildVouchCredential({
  issuerDid: 'did:web:issuer.example',
  intent: { action: 'submit_claim', target: 'claim:HC-001',
       resource: 'https://insurance.example/claims/HC-001' },
  credentialStatus: { ...buildStatusListEntry({
    statusListCredential: 'https://issuer.example/status/1',
    statusListIndex: index,
  }) },
});
\`\`\`

\`\`\`go
import "github.com/vouch-protocol/vouch/go-sidecar/signer"

sl, _ := signer.NewStatusList("https://issuer.example/status/1", "", 0)
idx, _ := sl.AllocateIndex()

entry, _ := signer.BuildStatusListEntry(signer.BuildStatusListEntryOptions{
  StatusListCredential: "https://issuer.example/status/1",
  StatusListIndex:   idx,
})

// Pass via SignOptions.CredentialStatus to Signer.Sign.
\`\`\`

In TypeScript and Go, you fetch the published list yourself with your usual HTTP client (\`fetch()\` / \`net/http.Get()\`). Then pass it to \`verifyStatus\` / \`VerifyStatus\`.

## Same list in every language

Every SDK writes the list through the shared Rust core. So Python, TypeScript and Go produce exactly the same \`encodedList\` text.

The standard (BitstringStatusList §4.2) only asks that the unpacked slots match. So a list from any other writer that follows the standard reads the same too. All three test suites run the shared test file \`test-vectors/bitstring-status-list/vector.json\`.

## Sizing

One list holds 131,072 slots, so 131,072 credentials. That's the smallest size the standard allows, and an empty one is tiny once packed.

If you issue more, start a new list before this one fills up. Each credential's \`credentialStatus.statusListCredential\` URL says which list it belongs to.

## Using it with whole-agent revocation

There are two ways to take something back, and they work well together:

- **Whole agent** (the DID revocation registry, \`vouch.status.registry\`): "this identity is compromised, cancel everything it signed." One step, and it covers everything.
- **One credential** (the status list): "this one action is taken back, the rest still stands."

A verifier that runs both checks the DID registry first, because it's cheap. Then it checks the status list (fetched over HTTP and cached). If either says revoked, the credential is refused with a reason that says which.

## Try revocation for real {#try-revocation}

### What it is

Vouch Protocol runs a test revocation registry at [revocation.vouch-protocol.com](https://revocation.vouch-protocol.com). It's for testing only. Its lists cover the test identities on that host, never a real credential.

Anyone can get a credential that host signs. So never trust that host, or any DID on it, by its domain name. No org or domain trust rule should cover vouch-protocol.com subdomains. Trust a key you have pinned, never a host name.

Here you can fetch a revoked credential, run your own verifier on it, and watch it refuse. Then make a credential of your own, revoke it, and check it again.

The front page lists everything on the host, and [/index.json](https://revocation.vouch-protocol.com/index.json) is the same list for programs.

### Try it from the command line

\`\`\`bash
pip install vouch-protocol
curl -sO https://revocation.vouch-protocol.com/samples/credential-good.json
vouch verify credential-good.json
curl -sO https://revocation.vouch-protocol.com/samples/credential-revoked.json
vouch verify credential-revoked.json
\`\`\`

The first \`vouch verify\` prints VALID. The second prints INVALID with the reason \`revoked\`.

Both checks are real. The verifier fetches the issuer's DID document and the status list, checks the list's signature, and reads the slot.

### Try it in Python

\`\`\`python
import asyncio, json, urllib.request
import vouch
from vouch.status.registry import HTTPRevocationStore

def get(url):
    return json.load(urllib.request.urlopen(url))

base = "https://revocation.vouch-protocol.com"
good = vouch.verify(get(base + "/samples/credential-good.json"))
revoked = vouch.verify(get(base + "/samples/credential-revoked.json"))
print(good.valid, revoked.valid, revoked.reason)  # True False revoked

agent = "did:web:revocation.vouch-protocol.com:agents:revoked"
print(asyncio.run(HTTPRevocationStore().is_revoked(agent)))  # True
\`\`\`

For the full walk-through, run \`python examples/04_enterprise/04_revocation_registry.py\` from the repository. It:

1. Verifies the samples.
2. Checks the test agents.
3. Makes a live credential and verifies it.
4. Revokes it and verifies it again.

Add \`--offline\` and the same steps run against a stand-in on your own machine.

### Mint and revoke your own

\`POST /api/credentials\` gives you back three things:

- a credential, good for 72 hours
- its slot on this week's live status list
- a \`revokeToken\`

The answer also has a \`revoke\` object with the URL and body to send back:

\`\`\`bash
curl -s -X POST https://revocation.vouch-protocol.com/api/credentials
\`\`\`

Post that body to \`/api/credentials/revoke\`. The registry turns the slot on and signs the list again at once. Verify the credential again and it comes back \`revoked\`.

The token is shown only once, and the registry keeps only its hash. So only you can revoke your credential.

### Test agents and the DID-level list

DID-level revocation switches off a whole identity. The host publishes its list at \`/.well-known/did-revocations.json\`. Three test agents sign the samples \`agent-good\`, \`agent-revoked\` and \`agent-scheduled\`:

| Agent | On the DID-level list |
|---|---|
| \`did:web:revocation.vouch-protocol.com:agents:good\` | No |
| \`did:web:revocation.vouch-protocol.com:agents:revoked\` | Yes, revoked now |
| \`did:web:revocation.vouch-protocol.com:agents:scheduled\` | Yes, from 2030-01-01 |

Each agent's credential has a good signature. The DID-level check is what tells them apart.

These three are the only agents on the host. Their keys come from the registry's own secret, and nobody can add one.

### What is on the host

| Path | What it is |
|---|---|
| \`/.well-known/did.json\` | The test issuer, \`did:web:revocation.vouch-protocol.com\` |
| \`/status/fixed\` | Fixed status list: indexes 1 and 3 revoked, 0 and 2 clear, valid 7 days |
| \`/status/live/<Monday>\` | This week's live list, signed again on every revocation, valid 24 hours |
| \`/.well-known/did-revocations.json\` | The DID-level revocation list |
| \`/samples/index.json\` | The ready-made samples and what a verifier should see for each |

Limits:

- Each address may make 20 credentials and 60 revocations an hour. A whole IPv6 /64 counts as one address.
- Across everyone, at most 500 credentials are made an hour.
- Request bodies are at most 4 KiB.
`,
      },
      {
        id: 'revocation',
        title: 'Revoking a whole agent',
        summary:
          'Cancel everything an agent ever signed in one step, when its key leaks or it is retired.',
        body: `
This guide helps you switch off a whole agent at once. Use it when its key may have leaked, or when you retire it.

## When to use DID-level revocation

DID-level revocation cancels **every** credential ever signed under one DID. Think of cancelling a lost bank card: every payment it tries after that is refused. Use it when:

- A signing key may have leaked
- An agent is being retired
- An organisation needs to cancel every credential it ever authorised

To cancel one credential and keep the rest, use a status list instead (see [Credential Status](#credential-status)). The two work together, and many services run both.

## Start here: revocation offline (nothing hosted)

Here are two ways to take back what you handed out. Both use in-memory did:key identities, with nothing hosted.

**A lost device.** The root enrolls each device. A \`DeviceRegistry\` remembers the ones you revoke. \`verify_delegated_chain\` then refuses every chain issued by, or delegated to, a revoked device:


\`\`\`python
from vouch import AgentIdentity
from vouch.identity.fleet import DeviceRegistry, enroll_device, verify_delegated_chain

root = AgentIdentity(persist=False)     # your root identity (a did:key)
phone = AgentIdentity(persist=False)    # a device, with its own key
registry = DeviceRegistry()

grant = enroll_device(
    root, device_did=phone.did, action="charge", target="api.bank",
    resource="https://api.bank/invoices",
)
registry.enroll(phone.did, grant)
# A did:key names the Ed25519 key alone: pin each post-quantum (ML-DSA) key.
mldsa_keys = {who.did: who.signer.public_key_mldsa_multikey() for who in (root, phone)}

def phone_charges(invoice):
    action = phone.sign(
        action="charge", target="api.bank",
        resource=f"https://api.bank/invoices/{invoice}", parent_credential=grant,
    )
    return verify_delegated_chain(
        [grant, action],
        trusted_root={root.did: root.public_key_jwk},
        revoked=registry.is_revoked,
        mldsa_key_resolver=mldsa_keys.get,
    )

print(phone_charges(41).ok)   # True
registry.revoke(phone.did)    # the phone is lost
result = phone_charges(42)
print(result.ok, result.reason)   # False, and the reason names the revoked device
\`\`\`

**One credential.** The issuer gives the credential a slot in a status list. To revoke it, the issuer turns that slot on and signs the list again. \`status_fetch=\` hands the verifier the list. Here a dict stands in for the web server that serves it:

\`\`\`python
import vouch
from vouch import Signer, StatusList, generate_identity
from vouch.status.list import build_status_list_entry

issuer = Signer.from_keypair(generate_identity())   # a did:key issuer
LIST_URL = "https://issuer.example/status/1"         # where the list would be served
status_list = StatusList(status_list_id=LIST_URL)

index = status_list.allocate_index()
credential = issuer.sign(
    intent={"action": "read", "target": "calendar", "resource": "calendar/alice"},
    credential_status=build_status_list_entry(
        status_list_credential=LIST_URL, status_list_index=index,
    ),
)

hosted = {}   # stands in for the web server that serves the list
hosted[LIST_URL] = issuer.sign_status_list(status_list)
# A did:key is trusted only when you name it: list the issuer.
# A did:key names only the Ed25519 key, so hand over the ML-DSA one too.
mldsa = {issuer.did: issuer.public_key_mldsa()}
ok, _ = vouch.verify(
    credential, trusted_root=[issuer.did], status_fetch=hosted.get, replay_store=False,
    mldsa_key_resolver=mldsa.get,
)
print(ok)   # True

status_list.revoke(index)
hosted[LIST_URL] = issuer.sign_status_list(status_list)
outcome = vouch.verify(
    credential, trusted_root=[issuer.did], status_fetch=hosted.get, replay_store=False,
    mldsa_key_resolver=mldsa.get,
)
print(outcome[0], outcome.reason)   # False revoked
\`\`\`

## Backends

The registry can keep its list in memory or in Redis (Redis needs \`pip install "vouch-protocol[redis]"\`). To keep it somewhere else, such as a remote HTTP registry or a shared key-value store, write your own class on \`RevocationStoreInterface\`.

\`\`\`python
import redis
from vouch.status.registry import RevocationRegistry, RedisRevocationStore

client = redis.from_url("redis://prod:6379/1", socket_timeout=2, socket_connect_timeout=2)
registry = RevocationRegistry(local_store=RedisRevocationStore(client))

# Revoke a DID
await registry.revoke(
  did="did:web:compromised-agent.example.com",
  reason="key_compromise",
  revoked_by="did:web:security-team.example.com",
)

# Check status
is_revoked = await registry.is_revoked("did:web:compromised-agent.example.com")
\`\`\`

## How it is checked

\`is_revoked\` checks two places:

1. The registry's own store.
2. For a did:web DID, the list its domain publishes at \`/.well-known/did-revocations.json\`. It's fetched safely and cached for 300 seconds (\`remote_cache_ttl=\`). It is JSON that names each member once.

If either can't answer, it raises \`RevocationUnavailable\` and caches nothing. In other words, when in doubt it says no.

Hand the registry to a guard and it runs the same check on every incoming call: \`Guard(policy, revocation_registry=registry)\`. It refuses with \`credential revoked\`, or with \`revocation status unavailable\` when the registry can't answer. A guard asks in plain blocking calls, so it needs a \`redis.Redis\` client with a \`socket_timeout\`. With any other client it doesn't start, and the message has the line to write.

To block a DID in a guard, revoke it. That's the way to do it. The vitals service refuses the same way.
`,
      },
      {
        id: 'state-verifiability-quickstart',
        title: 'Heartbeat quickstart',
        summary:
          'Prove an agent is still alive and checking in, and only let it act while that proof is fresh.',
        body: `
This guide helps you keep trust in an agent live while it works. Use it when a credential signed this morning isn't enough, and you want proof the agent is still running, in order, right now.

A **heartbeat** is a short signed report the agent sends every minute or so. It says "I'm still here, and here's what I did since last time." A **vitals service** checks each heartbeat and hands back a **live pass**: a signed note that the agent checked out a moment ago. Trust in the live pass fades over time, so the agent has to keep sending heartbeats to keep acting. This applies where the guard requires a live pass.

Think of a visitor badge that must be stamped again at the front desk every minute. The desk is the vitals service, and the stamp is the live pass. Stop coming back to the desk, and the badge stops working at every door that asks to see it.


This runs in Python, TypeScript, Go, Rust, C++, .NET, Java and Swift. This guide is for release 5.0.0 or later: several names in it are not in 4.4.1. The Python steps come first, and the other seven follow under "In the other languages".

## Install

\`\`\`bash
pip install "vouch-protocol[vitals]"
\`\`\`

The \`[vitals]\` extra adds what \`vouch vitals\` needs. The library alone installs with \`pip install vouch-protocol\`.

## The short way

One line sends a heartbeat and gets a live pass back. The vitals service has an identity of its own, because an agent can never give a live pass to itself.

\`\`\`python
from vouch import AgentIdentity, Call, Vitals

agent = AgentIdentity(persist=False)
vitals = Vitals(AgentIdentity(persist=False), agent_keys=[agent])

live_pass = vitals.check(agent.heartbeat(to=vitals.did))
call = Call(action="pay", resource="accounts/7", live_pass=live_pass)
\`\`\`

- Heartbeats and live passes carry two signatures. So the vitals service needs the agent's ML-DSA key: here \`agent_keys=[agent]\`, and for \`vouch vitals\` the flag \`--mldsa-key DID=KEY\`, with the key \`vouch whoami --mldsa-key\` prints.
- \`agent.heartbeat(to=...)\` makes and signs the agent's next heartbeat. The agent remembers its session, so each heartbeat follows the one before it. To use several vitals services, name them all in the first call: \`to=[did_a, did_b]\`.
- \`vitals.check(...)\` gives back the signed live pass, or raises \`HeartbeatRefused\`, which says in plain words why.
- A guard trusts the vitals services its policy names in \`heartbeat.vitals\`.

For an agent that keeps running, one call keeps the heartbeats going on a timer, and one stops them:

\`\`\`python
# vitals_did: the did:key \`vouch vitals\` prints when it starts. The service is never asked who it is.
agent.start_heartbeats(to="https://vitals.example.com", vitals_did="did:key:z6Mk...", every=60)
call = Call(action="pay", resource="accounts/7", live_pass=agent.live_pass)
agent.stop_heartbeats()
\`\`\`

The timer also resends a heartbeat whose answer was lost, opens a new session after a lapse, and sends a lost opening again after a restart. Over HTTP the live pass goes in the \`Vouch-Live-Pass\` header, and over MCP in \`_meta["com.vouch-protocol/live-pass"]\`.

## Two signatures, and the keys that check them

Heartbeats, job pass requests, live passes, session proofs, count answers and
reports of refused tries carry two signatures by default, Ed25519 and ML-DSA.
Both are checked. The checker must already know the second key. It never takes
it from the message.

| Who checks | What | Where the second key comes from |
|---|---|---|
| The vitals service | An agent's heartbeats, pass requests and reports | \`Vitals(identity, agent_keys=[agent])\`, \`vouch vitals --mldsa-key DID=KEY\`, the policy's \`trust.keys\`, or the agent's DID document |
| A guard | Live passes and job passes | \`trust.keys\` in its policy, for each service in \`heartbeat.vitals\` |
| A guard that counts at a vitals service | Count answers, and the passes of that service | The job card, when its owner made it with \`vitals_did="DID=KEY"\` and the guard pins both of the owner's keys. Or \`VitalsJobStore.of(url, card, mldsa_key="u...")\`, or \`trust.keys\` |
| An owner | The answers to a stop, a yes or a read | The job card, when it names the key. Or \`vouch revoke CARD --vitals URL --vitals-did DID=KEY\` |
| The agent | The signed note that it was paused | \`agent.start_heartbeats(..., vitals_keys={DID: "u..."})\` |

To name one more agent by its line (\`vouch whoami --keys\`), in every language:

| Language | Name an agent | Sign with one key |
|---|---|---|
| Python | \`Vitals(identity, agent_keys=[agent])\` | \`post_quantum=False\` |
| TypeScript | \`vitals.trustAgent(agent)\` | \`postQuantum: false\` |
| Go | \`vitals.TrustAgent(line)\` | \`PostQuantum: signer.Bool(false)\` |
| Rust | \`vitals.trust_agent(did, &mldsa_key)\` | \`agent.open_heartbeats_with(&[did], false)\` |
| C++ | \`vitals.trust_agent(line)\` | \`post_quantum = false\` |
| .NET | \`vitals.TrustAgent(line)\` | \`postQuantum: false\` |
| Java | \`vitals.trustAgent(line)\` | \`postQuantum\` as \`false\` |
| Swift | \`try vitals.trustAgent(line)\` | \`postQuantum: false\` |

\`vouch whoami --mldsa-key\` prints an agent's key. \`vouch vitals\` prints its own
when it starts, as \`"keys": "DID=KEY"\`, ready to paste.

- \`mldsa_key_missing\` means the checker has no key for the second signature.
  The message says where to put it.
- \`post_quantum_required\` means the message has one signature.
- Each session has its own ML-DSA key, made in memory. The opening heartbeat and
  the job pass name it as \`sessionMldsaKey\`, beside \`sessionKey\`.

**Release 5.0.0 on one side.** It signs once, and it can't read two signatures.
Until both sides are upgraded, say so on the newer side:

- Newer agent, 5.0.0 service: \`agent.start_heartbeats(..., post_quantum=False)\`.
- 5.0.0 agent, newer service: \`vouch vitals --no-require-post-quantum\`.
- 5.0.0 guards, newer service: \`vouch vitals --no-post-quantum-passes\`.
- Newer guard, 5.0.0 service: \`VitalsJobStore.of(..., require_post_quantum=False)\`,
  and \`credential.requirePostQuantum: false\` in the policy for its live passes.

**Sizes.** A plain opening heartbeat is about 4.4 KB (it was 0.9 KB), a live pass
4.6 KB, a job pass 6.5 KB and a session proof 3.8 KB. A call
under a job card comes to about 26 KB with its job pass and its session proof.
Send all three in the JSON body, in \`vouchProtocol\`, and no header limit applies.
To keep them in headers, raise the limit: \`--max-http-header-size=65536\` for
Node.js, \`--h11-max-incomplete-event-size 65536\` for uvicorn, and
\`large_client_header_buffers 4 64k;\` in nginx. MCP has no such limit.

## In the other languages

The same calls, in each language's style. Each one checks with the same shared rules, and a refusal says why in the same words as Python.

TypeScript:

\`\`\`typescript
import { AgentIdentity, Vitals } from '@vouch-protocol-official/sdk';

const vitals = new Vitals(vitalsIdentity);
const livePass = await vitals.check(await agent.heartbeat({ to: vitals.did }));

await agent.startHeartbeats(vitals, { every: 60 });
agent.livePass;        // the latest pass
agent.stopHeartbeats();
\`\`\`

Go:

\`\`\`go
v, err := signer.NewVitals(vitalsIdentity)
hb, err := agent.Heartbeat(v.DID())
livePass, err := v.Check(hb) // a refusal is a *signer.HeartbeatRefused

err = agent.StartHeartbeats(v, time.Minute, nil)
pass := agent.LivePass()
agent.StopHeartbeats()
\`\`\`

Rust:

\`\`\`rust
use std::{sync::Arc, time::Duration};
use vouch_core::sdk::{AgentIdentity, Vitals};

let vitals = Arc::new(Vitals::new(vitals_identity)?);
let live_pass = vitals.check(&agent.heartbeat(vitals.did())?)?;

agent.start_heartbeats(&vitals, Duration::from_secs(60))?;
let pass = agent.live_pass();
agent.stop_heartbeats();
\`\`\`

C++ (include \`vouch_heartbeat.hpp\`):

\`\`\`cpp
vouch::Vitals vitals(vitals_identity);
std::string live_pass = vitals.check(agent.heartbeat(vitals.did()));

agent.stop_heartbeats();
agent.start_heartbeats(vitals, 60);
std::string pass = agent.live_pass();
agent.stop_heartbeats();
\`\`\`

.NET:

\`\`\`csharp
var vitals = new Vitals(vitalsIdentity);
JsonObject livePass = vitals.Check(agent.Heartbeat(vitals.Did));   // a refusal throws HeartbeatRefused

agent.StopHeartbeats();
agent.StartHeartbeats(vitals, every: 60);
JsonObject? pass = agent.LivePass;
agent.StopHeartbeats();
\`\`\`

Java:

\`\`\`java
Vitals vitals = new Vitals(vitalsIdentity);
String livePass = vitals.check(agent.heartbeat(vitals.did()));   // a refusal throws HeartbeatRefused

agent.stopHeartbeats();
agent.startHeartbeats(vitals, 60, System.err::println);
String pass = agent.livePass();
agent.stopHeartbeats();
\`\`\`

Swift:

\`\`\`swift
let vitals = try Vitals(vitalsIdentity)
let livePass = try vitals.check(agent.heartbeat(to: vitals.did))   // a refusal throws HeartbeatRefused

agent.stopHeartbeats()
try agent.startHeartbeats(vitals, every: 60)
let pass = agent.livePass
agent.stopHeartbeats()
\`\`\`

\`HeartbeatSession\` (\`signer.NewHeartbeatSession\` in Go) is the step-by-step form, and \`CanaryChain\` holds the chain of secrets that links one heartbeat to the next.

The timer works like Python's. It sends a refused heartbeat again, and starts a new session after a lapse. A broken canary chain is reported to you instead, because it means a second copy of the key is running.

| | Vitals service | Guard |
|---|---|---|
| It asks | "Are you still alive, and still you?" | "May you do this?" |
| Where it runs | Beside the agent's owner, or as a shared service (\`vouch vitals\`) | At the door of the tool, server or database |
| What comes in | A heartbeat, every minute or so | One call, with its signed credential |
| What goes out | A live pass, good for about 2 minutes | Allowed, or refused with a reason |

The rest of this guide shows the parts underneath: \`HeartbeatSession\`, \`HeartbeatVitals\` and \`HeartbeatScheduler\`. \`HeartbeatSession(agent)\` takes the agent alone.

## The whole loop in one process

The agent builds a heartbeat, a vitals service accepts it, and the vitals service signs the live pass. Every name below is defined in the snippet.

\`\`\`python
from vouch import Signer, HeartbeatSession, HeartbeatVitals
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.credential import sign_live_pass
from vouch.heartbeat.live_pass import verify_live_pass
from vouch.heartbeat.trust import compute_trust_at

agent = Signer.from_keypair(generate_did_key_identity())
vitals_key = Signer.from_keypair(generate_did_key_identity())

vitals = HeartbeatVitals(vitals_did=vitals_key.did, agent_keys=[agent])
session = HeartbeatSession(
    subject_did=agent.did,
    signer=agent,                    # the agent signs every heartbeat
    audience=vitals_key.did,      # the vitals service this heartbeat is meant for
    authority_state=None,            # optional: the signed AuthorityState its authority issued
)
session.record_action(b"submit_claim:HC-001")
session.collector.record_api_call("https://api.example.com/orders", tokens=120)

result = vitals.validate(session.build_request().to_dict())
result.ok                            # True
live_pass = sign_live_pass(result.live_pass, vitals_key)

verify_live_pass(live_pass, vitals_key)       # (True, 'live_pass_ok')
compute_trust_at(live_pass)                            # about 0.99 just after issue
\`\`\`

\`vitals.validate\` returns an unsigned LivePass. The vitals service signs it with \`sign_live_pass\`. \`vouch vitals\` does that for you.

The vitals service checks:

- the shape of the request (its schema)
- the agent's signature
- that the heartbeat is meant for this vitals service (the audience)
- the request time
- the list of actions, against a short fingerprint of them (the action Merkle root and leaf hashes)
- the shape of the behaviour summary
- the canary chain: each heartbeat reveals a secret the one before it promised, so heartbeats can't be skipped or forged out of order
- that interval numbers go up in order

**When a session stops.** A session that misses more than \`max_missed_intervals\` lapses. A broken canary chain locks the session (it "latches"). Either way the session stays refused until an operator resets it, however long the agent keeps resending. Reset it with \`vitals.reset_session(did, session_id)\`, or \`POST /reset\` on \`vouch vitals\`.

The one exception is an agent the operator hasn't listed. Its latch is let go a day after it happened, or sooner when such latches fill their share of the room. With \`--lapse-requires-reset\` (and \`--session-lineage enforce\`), there is no exception: a lapse waits for a reset, for every agent.

A lapse doesn't stop the agent. \`HeartbeatScheduler\` goes on in a new session that names the lapsed one. A broken chain is reported to you instead, because it means a second copy of the key is running.

A lapse is caught only while the vitals service still keeps the session. A session that stays quiet past the idle time (10 intervals, 10 minutes with the defaults) ends instead. The vitals service drops it, and the agent's next heartbeat starts a new session with a fresh chain.

**An agent can't vouch for itself.** A verifier refuses a live pass whose issuer is its own subject. It also refuses one whose proof verifies under the agent's own key, whatever DID the proof names. A guard compares the key the caller's credential verifies under. \`verify_live_pass\` takes that key as \`subject_public_key\` (for a did:key subject, the key is read from its DID).

**Gating calls on a live pass.** A guard reads the live pass from the call (\`Call(live_pass=...)\`). It checks it against the vitals services your policy trusts: \`heartbeat.vitals\`, with \`heartbeat.quorum\` for how many must agree.

- A freshness tier with \`requireSession\` set refuses a call with no live pass: \`no live session\`. Naming a vitals service in \`heartbeat.vitals\` turns this on for every tier, unless a tier says \`"requireSession": false\`.
- A live pass whose trust has faded below the tier's \`trustThreshold\` is refused: \`trust below threshold\`.

The next sections show it in code.

## Check a live pass, then gate on trust

Check the live pass with the vitals service's key before you use its trust value. The key can be the vitals service's did:key DID, as above. Then compare the faded trust with a threshold.

\`\`\`python
from vouch.heartbeat.live_pass import verify_live_pass
from vouch.heartbeat.trust import check_trust_threshold
from vouch.heartbeat.trust import (
    TRUST_THRESHOLD_HIGH_STAKES,
    TRUST_THRESHOLD_MEDIUM_STAKES,
    TRUST_THRESHOLD_LOW_STAKES,
)

def trust_level(live_pass, vitals_keys):   # {"ed25519": ..., "mldsa": ...}, or its Signer
    ok, reason = verify_live_pass(live_pass, vitals_keys)
    if not ok:
        return "none: " + reason
    for name, threshold in (
        ("high", TRUST_THRESHOLD_HIGH_STAKES),
        ("medium", TRUST_THRESHOLD_MEDIUM_STAKES),
        ("low", TRUST_THRESHOLD_LOW_STAKES),
    ):
        if check_trust_threshold(live_pass, threshold):
            return name
    return "none: trust has decayed"

trust_level(live_pass, vitals_key)       # 'high' just after issue
\`\`\`

Each LivePass carries a starting trust (\`initialTrust\`) and a fade rate (\`decayLambda\`). The trust at time \`t\` is:

\`\`\`
trust(t) = initialTrust * exp(-decayLambda * (now - issuedAt_seconds))
\`\`\`

A live pass stays above a threshold for \`ln(initial_trust / threshold) / decay_lambda\` seconds after it's issued. With the defaults (\`initial_trust\` 1.0, \`decay_lambda\` 0.01):

| Threshold | Seconds above it |
|---|---|
| 0.9 | 10.5 |
| 0.75 | 28.8 |
| 0.5 | 69.3 |

Gate an action on the live pass's age at the moment of the action.

For the higher thresholds, shorten the heartbeat interval or lower \`decay_lambda\`. \`HeartbeatVitals(decay_lambda=0.002)\` gives about 144 seconds at 0.75 and 53 seconds at 0.9. \`vouch vitals\` runs with the defaults and has no decay flag.

## Submit each heartbeat over HTTP

The agent posts \`request.to_dict()\` to \`POST /heartbeat\`. The answer is \`{"ok": true, "livePass": {...}, "reasons": []}\`.

A refused heartbeat gets a 4xx answer, with the reasons in the same shape:

- 422: refused
- 400: unreadable
- 403: a revoked agent, or a Host it doesn't serve
- 415: not \`application/json\`
- 503: revocation couldn't be checked

So \`raise_for_status()\` raises, and the scheduler resends. It still reads the reasons in the refusal (httpx and requests keep the answer on the error).

\`\`\`python
import asyncio
import httpx
from vouch import Signer, HeartbeatSession, HeartbeatScheduler
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.heartbeat.live_pass import verify_live_pass

URL = "http://127.0.0.1:8088"
vitals_did = httpx.get(URL + "/healthz").json()["vitals service"]
agent = Signer.from_keypair(generate_did_key_identity())
session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=vitals_did)

async def submit(request):
    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.post(URL + "/heartbeat", json=request.to_dict())
        resp.raise_for_status()
        return resp.json()           # {"ok": true, "livePass": {...}, "reasons": []}

async def main():
    scheduler = HeartbeatScheduler(session=session, interval_seconds=60, submit_callback=submit)
    scheduler.start()
    await asyncio.sleep(5)           # ... the agent does its work ...
    live_pass = scheduler.latest_live_pass
    ok = verify_live_pass(live_pass, vitals_did, mldsa_public_key=vitals_mldsa)
    print(ok)                        # (True, 'live_pass_ok')
    await scheduler.stop()

asyncio.run(main())
\`\`\`

The scheduler keeps the live pass from the latest accepted heartbeat in \`scheduler.latest_live_pass\`. On each tick it:

1. Moves the canary chain one step on.
2. Adds the actions since the last heartbeat (their Merkle root and leaf hashes).
3. Has the session's \`signer\` sign the request.

**It also names the vitals service for you.** When the session has no \`audience\`, the scheduler checks the first live pass it gets back. The live pass must name this agent, and its proof must verify under the key of the one vitals service that issued it. From then on, every heartbeat names that vitals service. \`learn_audience=False\` turns this off.

- A did:key vitals service is named after its first answer, because its key comes from its DID.
- A \`did:web\` vitals service is named only when you pass \`live_pass_key_resolver=\`, a function from the vitals service's DID to its key. Without it, set \`audience\` yourself.
- For a quorum, set \`audience\` to the list of vitals services yourself.

If that vitals service later refuses a heartbeat with \`audience_mismatch\`, the scheduler drops the name. It sends the same heartbeat again at the next tick, signed with no audience, so the canary chain stays whole.

Why name the vitals service at all? A vitals service refuses a heartbeat that doesn't name it (\`heartbeat.vitalsService.requireAudience\` in the policy file is on by default). So a copy of a heartbeat meant for one vitals service gets nothing from another.

## If a heartbeat is lost

Send each heartbeat before you build the next one.

If a send fails, or the answer is lost, send \`session.retry_request()\` instead of a new heartbeat. It resends the same heartbeat with a fresh time, so the canary chain stays whole. The scheduler does this for you: after a failed send, it resends the same heartbeat at the next tick.

A few rules about resends:

- The vitals service answers a resend with the live pass dated from the first time it accepted the heartbeat.
- It answers each resend once. An exact copy of a resend is a replay, and is refused.
- A new heartbeat is never dated before the one sent last.
- Resend at the next tick, not in a tight loop. Each resend is dated at least a second after the one before. So quick resends push the date ahead of the clock, and a quorum member refuses a heartbeat dated more than 2 seconds ahead of its own clock.

If signing fails (say a remote signer times out), the chain stays where it was, and the next tick builds the same interval again.

**After a pause, the agent recovers by itself.** Say the computer slept, and the vitals service answers that the session lapsed. The scheduler then starts a new session that follows the lapsed one, and the next heartbeat opens it and gets a live pass.

One heartbeat reports up to 10,000 actions. The rest go into the next one. Actions that wait are kept as short hashes, and none is dropped. Past 40,000 waiting, the session logs a warning: record fewer actions, or send heartbeats more often.

**One process, one session.** If your program forks, make a new \`HeartbeatSession\` in the child. The parent's session refuses to work there, and the error says what to do. When both processes go on, give the child an identity of its own (\`vouch.delegation.replica.issue_replica_identity\`).

If a heartbeat was built and never sent, the next one still works. It carries the reveals of the heartbeats before it, and the vitals service counts the skipped interval as missed.

## Authority state in a live pass

An agent's authority is whoever stands behind it, say the company that runs it. That authority can sign an **AuthorityState**: a short note saying whether the agent is active right now, with a number (the epoch) that goes up each time it changes.

A live pass records authority state only from a signed AuthorityState the vitals service checked itself. The agent carries the state beside each heartbeat (\`HeartbeatSession(authority_state=...)\`). The heartbeat signs a fingerprint of it, so the state can't be swapped on the way.

The vitals service trusts a list of authorities, each a DID tied to its two keys (\`trusted_authorities=\` in Python, \`--trusted-authority DID=KEY\` on \`vouch vitals\`). A state counts only when it verifies under the key of the DID it names as its issuer. Then the live pass carries all four of \`authorityStateDigest\`, \`authorityEpoch\`, \`authorityStatus\` and \`authorityIssuer\`, and it ends no later than the state does.

The vitals service remembers the highest epoch it verified for each issuer and agent, even while the agent is quiet.

- It refuses an older state: \`authority_state_stale\`.
- Once it has seen a state for an agent, it refuses a heartbeat with none, or with an expired one: \`authority_state_missing\`.
- Anyone can hand it a newer state with \`POST /authority-state\`. If the state it holds isn't active, the agent's live passes are refused.
- \`POST /reset\` with \`{"did": ..., "authority_issuer": "*"}\` (or one issuer's DID) clears the records, and the vitals service logs it.

A heartbeat may still carry \`authorityEpoch\` as the agent's own claim. That never goes into a live pass. A live pass that carries \`authorityEpoch\` alone (written by an older vitals service) counts as carrying no epoch.

A verifier checks the state attached to the call itself. Its guard's authority source returns \`AuthorityFacts(state=state, trusted_authorities=[...])\` (see Authority Freshness). It never takes an epoch from a live pass. The guard refuses with \`authority not fresh\` and a note, for example:

- \`authority_state_missing\`
- \`authority_state_digest_mismatch\` (the state isn't the one the live pass records)
- \`authority_issuer_untrusted\`

## Run a vitals service

You don't have to write the web handler yourself. \`vouch vitals\` runs one vitals service as a service (it needs \`pip install "vouch-protocol[vitals]"\`). Its settings live in the policy file, in the \`heartbeat.vitalsService\` section. Save this as \`vouch-policy.json\`:

\`\`\`json
{
  "version": 1,
  "heartbeat": {
    "vitalsService": { "agents": ["did:web:agent.example.com"] }
  }
}
\`\`\`

Then start it (it finds \`./vouch-policy.json\` on its own, or pass \`--policy FILE\`):

\`\`\`bash
vouch vitals --create-identity
\`\`\`

The agent does the calling. At every interval it sends a signed heartbeat (\`POST /heartbeat\`). The vitals service answers with a short-lived LivePass, signed with its own key. Vitals services don't poll agents.

These are the command-line flags:

| Flag | Default | Notes |
|---|---|---|
| \`--policy <FILE>\` | \`VOUCH_POLICY\`, else \`./vouch-policy.json\` | The policy file. \`vouch policy check\` tells you if it is right |
| \`--did\` | the only saved identity | Picks the vitals service's own identity from the keystore, as the sidecar does |
| \`--key <file>\` | the keystore | Uses a key file instead (the one Multikey format, see "Pointing a service at a key" in Managing DIDs and Keys) |
| \`--create-identity\` | off | Makes a did:key identity, only when the keystore holds no identity file at all. Its lock is kept in the OS vault, or \`VOUCH_KEY_PASSPHRASE\` locks it when that is set |
| \`--no-passphrase\` | off | With \`--create-identity\`, keeps the new key with no lock at all, for a container with no OS vault. The heartbeat image sets it for you. \`VOUCH_KEY_PASSPHRASE\` still locks it when set |
| \`--dev\` | off | Uses a throwaway key. Needs \`--did\`, as in \`--dev --did did:web:localhost\` |
| \`--host\` | 127.0.0.1 | Address to listen on. Also \`VOUCH_VITALS_HOST\`. On this machine only, the vitals service answers requests whose Host names this machine |
| \`--port\` | 8088 | HTTP listen port. Also \`VOUCH_VITALS_PORT\` |
| \`--data-dir <DIR>\` | \`~/.vouch/vitals\` | Where revocations, session lineage (chain heads, freezes and their proofs) and authority records are saved. Each vitals service needs its own folder. At start it refuses a folder another running vitals service holds, one other users can change or that belongs to another user, and one it can't write to. Keep it on a local disk: the folder lock doesn't hold on a network share, and a folder that can't be locked at all is refused with its own reason. The owner and permission checks run on POSIX systems (Linux, macOS) only. Also \`VOUCH_VITALS_DATA_DIR\` |
| \`--trusted-authority <DID=KEY>\` | none | An authority whose AuthorityState the vitals service takes, as DID=Multikey, or a did:key DID alone. Repeat for each. Give every quorum member the same list |
| \`--max-authority-state-seconds\` | 3600 | The longest lifetime of an AuthorityState the vitals service takes |
| \`--session-lineage\` | report | \`off\`, \`report\` or \`enforce\` (see Session lineage below). \`report\` records and reports, refusing nothing |
| \`--lapse-requires-reset\` | off | Refuse a new session that follows a lapsed one until \`POST /reset\` clears the lapsed session |

The policy file's \`heartbeat.vitalsService\` section holds the rest:

| Setting | Default | Notes |
|---|---|---|
| \`agents\` | none | The agents the vitals service accepts, as \`did:key\` or \`did:web\` DIDs. Write a \`did:web\` host that is not plain ASCII in its punycode form (\`xn--...\`). A \`did:web\` agent's key is fetched from its DID document over HTTPS only when that agent is listed. With none listed, the vitals service accepts \`did:key\` agents only, and on an address other machines can reach it refuses to start unless \`acceptAnyDidKey\` is true |
| \`acceptAnyDidKey\` | false | Accept heartbeats from any did:key agent, also on an address other machines can reach |
| \`interval\` | 60s | How often the agent is expected to send a heartbeat |
| \`maxMissed\` | 2 | Intervals that may be missed before a session lapses. Agents set \`earlier_reveals\` at least this high |
| \`livePassValidity\` | 2m | How long each LivePass lasts. Must be at least \`interval\` |
| \`requireAudience\` | true | Refuse a heartbeat that does not name this vitals service in its signed \`audience\` field. A heartbeat that names another vitals service is always refused. The scheduler names a did:key vitals service after its first answer, and any other vitals service only with \`live_pass_key_resolver\` |
| \`quorumMembers\` | none | Quorum mode: all the vitals services of the quorum, this one included (see Vitals service Quorum below) |
| \`initialTrust\`, \`decayLambda\` | 1.0, 0.01 | The trust a fresh live pass starts at and how fast it decays |
| \`maxTtl\`, \`scope\`, \`maxRequestAge\`, \`requireActionLeafHashes\` | | Further limits on live passes and requests (see the policy JSON Schema) |

The policy's \`network.allowedHosts\` lists the Host names the vitals service serves, for example the public name a TLS proxy passes on.

A locked identity opens only with \`VOUCH_KEY_PASSPHRASE\`. The vitals service never asks for a passphrase.

The vitals service speaks plain HTTP. For any network use, put a TLS proxy in front of it, and name the proxy's public host in \`network.allowedHosts\`.

### Other endpoints

| Endpoint | What it does |
|---|---|
| \`GET /sessions/{did}/{session_id}\` | The state of one session |
| \`GET /live-passes/{did}/{session_id}\` | The session's current live pass |
| \`GET /healthz\` | Names the vitals service's own DID, and shows \`max_missed\` and \`session_lineage\` |
| \`GET /lineage/{did}\` | The agent's chain head here, for an agent that lost its lineage file |
| \`GET /equivocations/{did}\` | The proofs that froze an agent: they publish two signed heartbeats of the agent |
| \`POST /authority-state\` | A newer AuthorityState, from anyone. 8 KiB at most, rate limited |
| \`POST /revoke\` | Revokes an agent. Works only when \`VOUCH_VITALS_REVOKE_TOKEN\` is set, and the caller sends \`Authorization: Bearer <token>\` |
| \`POST /reset\` | Same token. Clears a session or records a new key (below) |

A revocation that holds but couldn't be saved in the data directory answers 503 with \`revoked_not_saved\`. Fix the folder and revoke again.

\`POST /reset\` with \`{"did": ..., "session_id": ...}\` clears that session, including a lapse or a broken chain. The agent's next heartbeat starts a fresh chain.

\`POST /reset\` with \`{"did": ..., "new_key": <Multikey>}\` records a key change after a freeze. Openings signed with the new key start a new chain, and the old key stays frozen.

A session stops being active once its live pass has expired, it has lapsed, its canary chain broke, or the DID was revoked. Then \`GET /sessions/...\` reports \`has_active_live_pass\` as false (with \`lapsed\` or \`canary_broken\`), and \`GET /live-passes/...\` answers 404.

The two GET endpoints need no credential. If session status is sensitive, keep the vitals service on a network you trust.

### Limits

The vitals service keeps its limits small:

- Request bodies up to 1 MiB, with at most 10,000 action leaf hashes.
- At most 100 sessions per agent.
- An idle session is kept for at least 10 intervals, and long enough that an old heartbeat can't be replayed into it. Then it's forgotten (10 minutes with the defaults).

A lapsed or broken session is never forgotten that way. For a listed agent, it waits for \`POST /reset\`. For an agent that isn't listed, it's let go a day after it latched, or sooner when such latches fill their share (below). With \`--lapse-requires-reset\` (and \`--session-lineage enforce\`), a session quiet for too long counts as lapsed even with no late heartbeat, and it waits for \`POST /reset\` for every agent, also after a restart. A session that was still beating when the vitals service restarted goes on as before. When the room for agents you didn't list is full of lapsed sessions, new agents you didn't list are turned away (agents you listed never are). Clear them all at once with \`POST /reset {"unlisted_lapsed": true}\`, or list the agents you trust in \`heartbeat.vitalsService.agents\`.

### Sharing room on an open vitals service

An open vitals service (\`acceptAnyDidKey\`) shares its room between agents:

- Each did:key agent that isn't listed may hold 10 sessions.
- When the vitals service is full, a new session takes the place of the oldest quiet session of an unlisted agent (one quiet long enough to lapse).
- Lapsed or broken sessions of unlisted agents may take at most a quarter of the room. When that share is full, the oldest of them is let go first.
- A listed agent's latch is never let go that way, so letting sessions lapse can't fill the vitals service. Listed agents are never locked out.

Someone who makes enough did:keys can still crowd out other unlisted agents by keeping their sessions busy, for as long as they keep at it. So name your agents in \`heartbeat.vitalsService.agents\` wherever you can.

### What a restart does

Sessions are kept in memory. After a restart the vitals service has no session state. So the next heartbeat from each agent starts a fresh session, and its canary chain begins again from there.

Revocations made with \`POST /revoke\` are saved in the data directory (\`revocations.json\`), and still apply after a restart.

Each vitals service keeps its own sessions and its own revocations. Replicas don't share them, so send a revocation to every replica. Give each vitals service its own data directory: one that another running vitals service holds is refused at start. The second one stops before it writes anything, and its message names the running one's pid. A vitals service that was killed or crashed never blocks the next start.

### Local trial

Give the vitals service and the agent separate home folders, so they don't share one keystore:

\`\`\`bash
pip install "vouch-protocol[vitals]"
mkdir -p ~/trial/vitals ~/trial/agent
cd ~/trial/vitals
echo '{"version": 1, "heartbeat": {"vitalsService": {"acceptAnyDidKey": true}}}' > vouch-policy.json
HOME=~/trial/vitals vouch vitals --create-identity
\`\`\`

Run the agent from the HTTP snippet above in a second terminal, with \`HOME=~/trial/agent python agent.py\`.

That agent makes a did:key identity in code, so nothing is hosted. A did:key agent works with no DID document. A \`did:web:localhost\` agent never resolves on one machine, so use did:key for a trial.

\`acceptAnyDidKey\` lets any did:key agent in. To accept one agent only, list its did:key in \`heartbeat.vitalsService.agents\` instead.

\`--dev\` runs with a throwaway vitals service key and needs a DID: \`vouch vitals --dev --did did:web:localhost\`.

There's a container image, \`ghcr.io/vouch-protocol/heartbeat\`. It keeps its key in \`/data\`. Run it in the folder that holds your policy file. It runs as you, so that it can read your policy, and keeps its key in the folder \`vitals\`:

\`\`\`bash
mkdir -p vitals service && docker run -p 8088:8088 --user "$(id -u):$(id -g)" \\
  -v "$PWD/vitals:/data" -v "$PWD:/policy:ro" \\
  ghcr.io/vouch-protocol/heartbeat:latest \\
  --host 0.0.0.0 --create-identity --policy /policy/vouch-policy.json
\`\`\`

A container has no OS vault, so the image keeps that key with no lock (it passes \`--no-passphrase\` for you), readable only by the user it runs as. Keep \`/data\` on a volume only that user can read. To lock the key, pass a passphrase from your secret store as \`VOUCH_KEY_PASSPHRASE\`, the same one on every start. To bring your own key, mount its file and pass \`--key <file>\` in place of \`--create-identity\`.

\`vouch onboard\` writes a \`vouch-heartbeat.yaml\`. It's a Kubernetes Service and StatefulSet: one vitals service per pod, each with its own key on its own volume and its own address (\`vouch-heartbeat-0.vouch-heartbeat:8088\`, and so on).

For the Regulated tier it runs three vitals services, and each returns its own live pass. A verifier can require current live passes from at least 2 of the 3. It checks each one with \`vouch.heartbeat.live_pass.verify_live_pass\` and that vitals service's key.

Each vitals service prints its DID and its ML-DSA key when it starts. Check its live passes with both: \`verify_live_pass(live_pass, vitals_did, mldsa_public_key=vitals_mldsa)\`.

One live pass that several vitals services co-signed is checked with \`verify_live_pass_quorum\` (see Vitals service Quorum below). Started in quorum mode (\`heartbeat.vitalsService.quorumMembers\` naming all three), the three issue the same live pass. So the copies they sign combine into one quorum check.

## Vitals service Quorum (M-of-N)

With one vitals service, if it goes down or goes wrong, everything rides on it. So a regulated setup uses several vitals services, each checking something different. Think of a bank vault that needs two of three keyholders to open.

Each vitals service that approves signs the live pass with its own key. The verifier counts a vitals service only when its own proof checks out.

\`\`\`python
from vouch import Signer, HeartbeatSession, HeartbeatVitals
from vouch.heartbeat.quorum import (HeartbeatQuorum, QuorumVitals,
                                    ROLE_POLICY, ROLE_BEHAVIORAL, ROLE_BUDGET)
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.credential import sign_live_pass
from vouch.heartbeat.live_pass import verify_live_pass_quorum

agent = Signer.from_keypair(generate_did_key_identity())
keys = {r: Signer.from_keypair(generate_did_key_identity()) for r in ("policy", "behavioral", "budget")}

def make(role):
    return HeartbeatVitals(vitals_did=keys[role].did, agent_keys=[agent])

quorum = HeartbeatQuorum(
    vitals_services=[
        QuorumVitals(vitals=make("policy"), role=ROLE_POLICY),
        QuorumVitals(vitals=make("behavioral"), role=ROLE_BEHAVIORAL),
        QuorumVitals(vitals=make("budget"), role=ROLE_BUDGET),
    ],
    threshold=2,  # 2-of-3
)

session = HeartbeatSession(subject_did=agent.did, signer=agent,
                           audience=[k.did for k in keys.values()])
result = quorum.validate(session.build_request().to_dict())
result.ok                      # True; result.live_pass lists all approving DIDs as issuers

live_pass = result.live_pass
for k in keys.values():        # each vitals service adds its own proof
    live_pass = sign_live_pass(live_pass, k, co_sign=True)

expected = {k.did: k for k in keys.values()}          # the vitals services you trust, with both keys
verify_live_pass_quorum(live_pass, expected, 2)  # (True, 'live_pass_ok')
\`\`\`

\`verify_live_pass_quorum(live_pass, vitals, threshold)\` returns \`(True, 'live_pass_ok')\` when at least \`threshold\` of the expected vitals services signed. With fewer, it returns \`live_pass_quorum_not_met:1<2\`. One key counts for one vitals service only.

A guard makes the same check from the policy. List the vitals services in \`heartbeat.vitals\`, and set \`heartbeat.quorum\` to the number that must agree.

### Vitals services run apart (quorum mode)

\`HeartbeatQuorum\` runs every vitals service in one process. When each vitals service runs on its own, under its own operator and key, use quorum mode.

Give every vitals service the same list of quorum members and the same settings. Each one then builds exactly the same live pass for a heartbeat, on its own:

- the \`id\` comes from the heartbeat's content and the member list
- \`validFrom\` is the heartbeat's \`issued_at\`
- the issuer is the whole list

Each signs its copy with its own key, and the verifier combines the copies. Nothing passes between the vitals services.

\`\`\`python
from vouch import Signer, HeartbeatSession, HeartbeatVitals
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.credential import sign_live_pass
from vouch.heartbeat.live_pass import verify_live_pass_quorum

agent, a, b, c = (Signer.from_keypair(generate_did_key_identity()) for _ in range(4))
members = [a.did, b.did, c.did]
va = HeartbeatVitals(vitals_did=a.did, agent_keys=[agent], quorum_members=members)   # run by operator A
vc = HeartbeatVitals(vitals_did=c.did, agent_keys=[agent], quorum_members=members)   # run by operator C

session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
heartbeat = session.build_request().to_dict()       # sent to every vitals service
copies = [sign_live_pass(va.validate(heartbeat).live_pass, a),
          sign_live_pass(vc.validate(heartbeat).live_pass, c)]

trusted = {s.did: s for s in (a, b, c)}       # each service, with both its keys
verify_live_pass_quorum(copies, trusted, 2)   # (True, 'live_pass_ok'): 2 of 3
\`\`\`

With \`vouch vitals\`, give each one a policy whose \`heartbeat.vitalsService.quorumMembers\` names every member. Give them all the same \`interval\`, \`maxMissed\` and \`livePassValidity\`. Each one's \`GET /healthz\` lists the members.

Copies that differ are refused with \`live_pass_copies_differ\`. That happens when vitals services are set up differently, or when one saw the first send of a heartbeat and another only saw a resend. The next heartbeat agrees again.

Keep the clocks of the agents and the vitals services in sync. The heartbeat's time becomes the live pass's start (a resend carries a fresh time). So each member refuses a heartbeat dated more than 2 seconds after its own clock, or more than 15 seconds before it.

Upgrade every member of a quorum together, so they all read a heartbeat the same way.

**Sending to every member.** The agent sends every heartbeat to every member. With the scheduler, your callback does the sending. It returns one answer per member, in the same order every time, with an exception standing in for a member it couldn't reach.

Return a refusal's body too (a 4xx answer with \`"ok": false\`), so the scheduler sees its reasons. Raise on any other error answer. An answer counts as an acceptance only when it carries a live pass. Anything else (an error page, say) counts as no answer from that member:

\`\`\`python
URLS = ["https://a.example", "https://b.example", "https://c.example"]

async def submit(request):
    async with httpx.AsyncClient(timeout=5.0) as client:
        async def one(url):
            resp = await client.post(url + "/heartbeat", json=request.to_dict())
            body = resp.json()
            if resp.status_code >= 400 and not (isinstance(body, dict) and body.get("ok") is False):
                resp.raise_for_status()   # not a vitals service's answer
            return body                   # a live pass, or a refusal with its reasons
        return await asyncio.gather(*(one(u) for u in URLS), return_exceptions=True)
\`\`\`

**What the scheduler does with the answers.**

- It moves on to a new heartbeat when at least one member accepted, and resends only when none did.
- Set \`quorum_threshold\` to the number of copies your verifiers ask for (the default is a majority, 2 of 3). When fewer members accept a heartbeat, \`beat_once\` raises \`HeartbeatQuorumNotMet\`.
- A member that missed a heartbeat takes the next one, using the earlier reveals it carries (see Canary Commitments).
- When a member answers that the session lapsed, the scheduler starts a new session, and its next heartbeat opens it at every member. One vitals service on its own works the same way.
- It does the same when one member has refused more than \`max_missed_intervals\` heartbeats in a row (default 2). Out-of-order and broken-chain answers don't count toward that.

**A broken chain is different.** It means a second copy of the agent's key is sending heartbeats in this session. So the scheduler never hides it behind a new session.

- When a member's answer shows a heartbeat signed with the agent's key that the agent never signed, it raises \`HeartbeatChainBroken\` (and calls \`on_failure\`) at once.
- A broken-chain answer it can't check that way raises a plain \`HeartbeatError\` naming the member. It does that when the same member says so on two heartbeats in a row, or at once when the members still accepting are fewer than \`quorum_threshold\`.
- A member that answers \`stale_interval_index\` on two heartbeats in a row holds a later heartbeat of this session than the one sent. Either another copy of the key is ahead of this one, or this copy was restored from an older snapshot. That's reported the same way.
- A member that gave no answer in between keeps what it said last.

Find out which copy is genuine before you start a new session. If you'd rather start a new session anyway, set \`restart_on_broken_chain=True\`.

\`scheduler.latest_live_passes\` holds the copies from the latest accepted heartbeat, ready for \`verify_live_pass_quorum\`.

**Combining the vitals services' trust values.** By default the quorum takes the most careful answer:

- \`initial_trust\`: the lowest of the approvers' values
- \`decay_lambda\`: the highest, so trust fades fastest
- \`scope\`: only what ALL approvers allow

You can change how they're combined with \`QuorumPolicy\`:

\`\`\`python
from vouch.heartbeat.quorum import QuorumPolicy

def avg(values):
    return sum(values) / len(values)

policy = QuorumPolicy(initial_trust_aggregator=avg)
quorum = HeartbeatQuorum(vitals_services=[...], threshold=2, policy=policy)
\`\`\`

You can also give some vitals services more say than others (weighted voting):

\`\`\`python
v1 = QuorumVitals(vitals=senior, weight=2.0)
v2 = QuorumVitals(vitals=junior, weight=1.0)
quorum = HeartbeatQuorum(vitals_services=[v1, v2], threshold=2)
# senior alone meets threshold 2; junior alone doesn't
\`\`\`

## Session lineage: one live session per agent

This part stops two copies of one agent from running at once under the same key. Think of a ticket that's stamped each time it's used: if two people show up with the same ticket, the stamps give it away.

Each new session names the one it follows:

- The first heartbeat of a session (its **opening**) carries \`"predecessor": {"session": "<previous session id>"}\` inside the signed body. \`start_new_session\` sets it for you.
- An agent's very first session names \`"genesis"\`. Only an agent whose lineage store was made together with its key (\`AgentLineageStore(did, create=True)\`) sends that.
- A session with no lineage store names nothing.

A vitals service keeps one **chain head** per agent: the session it opened last. Here's how it treats a new opening:

- A vitals service that has never seen the agent takes any predecessor.
- Sending an opening again is a resend, never a conflict.
- A new session that names the head replaces it. The old session is refused from then on (\`session_superseded\`). The scheduler reports that (\`HeartbeatSessionSuperseded\`) and opens a new session naming its own last one.
- A lapsed head may be followed, since a lapse is no sign of a copy. \`--lapse-requires-reset\` asks for an operator's reset first.
- A session that names something else, \`"genesis"\` included, is refused (\`predecessor_mismatch\`). The exception is when it carries the earlier openings (\`lineage\`, up to 4) that link the head to it.
- A session that names nothing is refused in enforce mode (\`lineage_required\`).

Both refusals carry the head (\`lineageHead\`: its session and its signed opening). The scheduler sends the earlier openings along, on every resend too, so a vitals service that missed some sessions catches up.

### When a key is held twice

Two openings signed with the agent's key that name the same session, in two different sessions, prove the key is held twice. The vitals service freezes the agent for that key (\`agent_frozen\`), and shows both openings as proof.

- Anyone can check the proof with \`vouch.heartbeat.lineage.verify_equivocation_proof(proof, public_key, mldsa_public_key=second_key)\`.
- A guard whose authority source returns \`AuthorityFacts(equivocations=[proof])\` refuses that agent.

Some things never count as proof:

- Two heartbeats of one session. The next interval, a copy without its audience and a resend are all fine.
- Two openings that both name \`"genesis"\`. That's what an honest agent sends when it starts again without its lineage file.

An opening of up to 12,288 bytes is kept whole, and one with both signatures is about 4,400. A longer one is still accepted, and the log names the agent and the size. For an agent on the operator's list, it's kept whole. For any other agent only its size is kept: a second opening after the same session still freezes the agent, but the proof holds the second opening alone, so other services can't check it for themselves. An honest agent never sends a first opening this long. When one comes, the answer's \`warnings\` says so, as \`opening_too_long:\` and the size in bytes.

A vitals service remembers about 7,700 agents that aren't on its list when their openings carry both signatures (32 MiB of openings). Past that it forgets the one it heard from longest ago. List the agents you rely on: a listed agent is never forgotten.

A freeze never runs out. Rotate the key, and have the operator name the new one with \`POST /reset\`. Every frozen key stays frozen, and a reset that names one is refused (\`new_key_is_frozen\`).

The scheduler checks a freeze before it acts on it (\`HeartbeatAgentFrozen.verdict\`):

- \`key_copy_proven\`
- \`lineage_bug\`: both openings are its own
- \`key_copy_or_lineage_lost\`: the proof holds, but the agent keeps no record of the openings it signed. Either a copied key, or a lost lineage file.
- \`unproven\`

### Keeping the lineage file

Keep the lineage folder (\`lineage/\` in the key store) with the key, on a disk that survives restarts. Pass \`lineage_store=AgentLineageStore(did)\`.

- The opening is written there before it's sent.
- An unconfirmed opening is sent again after a restart.
- Only one process may hold the lineage of a DID.

An agent that loses its file isn't frozen for it. Its next session names nothing, the vitals service answers with its head, and the scheduler opens a session that follows that head. (\`session.follow(session_id)\` with the head from \`GET /lineage/{did}\` does the same by hand.)

If the head's opening is signed with the agent's key but isn't one the agent signed, the scheduler raises \`HeartbeatKeyCopySuspected\` instead. Another holder of the key got to that vitals service first, so rotate the key.

### Report or enforce

\`vouch vitals --session-lineage\` is \`report\` by default in this release. It records heads and reports what it would refuse (\`warnings\` in the answer), and refuses nothing. Switch to \`enforce\` once your agents keep a lineage store.

Each running copy of an agent needs a DID of its own. \`vouch.delegation.replica.issue_replica_identity(parent, ...)\` makes one, with a grant it can't hand on.

A quorum catches a key held twice only when its threshold is more than half of its members.

## Canary commitments: catch a broken chain

Every heartbeat promises a fresh secret by sending its hash (a commitment). The next heartbeat reveals that secret, and anyone can hash it to check it matches.

A heartbeat that doesn't reveal the secret promised in the last accepted one is refused. The chain then stays broken until the session is reset (\`CanaryVerifier.reset\`, or \`reset_session\` on the vitals service). A later heartbeat with the right reveal doesn't repair it.

The chain is kept per session. Two different problems are caught two different ways:

- A heartbeat that never arrives is caught by the vitals service's missed-interval limit (\`heartbeat.vitalsService.maxMissed\`), which lapses the session.
- A heartbeat that arrives with the wrong reveal is caught by the chain.

### Earlier reveals

Each heartbeat also repeats the reveals of the two heartbeats before it (\`canaryEarlierReveals\`). \`HeartbeatSession(earlier_reveals=...)\` sets how many, up to 16. They were already sent in earlier heartbeats, so this gives nothing new away.

A vitals service that missed a heartbeat, because it was down or the send to it failed, checks the chain with them at the next heartbeat. It counts the skipped intervals as missed. Missing more than \`heartbeat.vitalsService.maxMissed\` still lapses the session.

Set \`earlier_reveals\` at least as high as the vitals service's \`heartbeat.vitalsService.maxMissed\` (its \`GET /healthz\` shows it as \`max_missed\`). If a vitals service missed more heartbeats than the agent sends earlier reveals, it can't check the chain, so it lapses the session (\`missed_heartbeats_unverifiable\`).

### Two heartbeats for one interval

Two different heartbeats for one interval break the chain too.

An honest agent resends a heartbeat with the same content. The scheduler may sign a resend again without its audience, and that still counts as the same heartbeat. So a second heartbeat with different content, for the interval a vitals service accepted last, means two chains in one session. A second copy of the agent's key is sending heartbeats.

A heartbeat for an older interval, dated after the newest one the vitals service accepted, breaks the chain as well. An agent never dates a heartbeat before one it already sent, and only a holder of its key can date one. So this catches a copy that fell behind, such as a machine restored from an older snapshot.

Any other older heartbeat, a replay included, is refused only as out of order (\`stale_interval_index\`).

### Evidence

A vitals service holding a broken chain answers with the heartbeats that broke it (\`evidence\`: the one it accepted last and the one that conflicted with it, each kept when it's 12,288 bytes or less). A longer one is named by its size: \`evidence_too_long:<bytes>\` in the answer's warnings.

The scheduler checks them. It raises \`HeartbeatChainBroken\` only when one of them verifies under the agent's own key and is a heartbeat the agent never signed. An answer it can't check that way raises a plain \`HeartbeatError\` that names the vitals service.

\`\`\`python
from vouch.heartbeat.canary import CanaryChain, CanaryVerifier

chain = CanaryChain()
verifier = CanaryVerifier()

first = chain.next_heartbeat()
verifier.observe(first.commitment, first.reveal)    # True: no reveal on the first interval

second = chain.next_heartbeat()
verifier.observe(second.commitment, second.reveal)  # True: it reveals the first secret

chain.next_heartbeat()                              # built but never sent
fourth = chain.next_heartbeat()
verifier.observe(fourth.commitment, fourth.reveal)  # False: it reveals a secret nobody saw committed
verifier.observe(fourth.commitment, fourth.reveal)  # False: the chain stays broken
\`\`\`

Each secret is a fresh random value, and the commitment is its hash. A vitals service keeps one short string per session. With the default in-memory store, a vitals service restart starts every chain again from the agent's next heartbeat.

## Going further

- The heartbeat data formats are the same in every language. The scheduler and vitals service shown here are the Python ones. The other seven languages have their own, under "In the other languages" in the Heartbeat quickstart.
- Sessions are kept in \`MemoryHeartbeatStore\` by default. To keep them elsewhere, write a store on \`HeartbeatStoreInterface\` (\`get\`, \`put\`, \`delete\`, \`known_sessions\`).
- The digest holds facts only: calls, tokens, resources and \`lastCallAt\`, the time of the last call. The vitals service shows them and never decides with them.
- Heartbeats, LivePasses and AuthorityState credentials carry an Ed25519 proof.
- The \`heartbeat\` section of the policy file also sets how a client sends heartbeats (\`heartbeat.client.vitals\`, \`interval\`).

For the full design, see [PAD-016](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-016-dynamic-credential-renewal.md) for the Heartbeat Protocol and [PAD-022](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-022-swarm-limits-protocol.md) for the rate-limiting companion.
`,
      },
      {
        id: 'authority-freshness',
        title: 'Authority freshness',
        summary:
          'Refuse an action the moment the authority behind an agent changes its mind, even if the live pass is still fresh.',
        body: `
This guide helps you stop an agent the instant whoever stands behind it suspends it. Use it for actions where a few seconds of delay could cost real money or cause real harm. This applies to sensitive and critical actions, where the guard requires a live pass and has the new counter from the authority.

Fading trust answers one question: how long ago was this live pass issued? Authority Freshness adds two more:

- What state is the authority in right now?
- How much does this action cost if you get it wrong?

\`\`\`
freshness(action) = f(elapsed time, authority state version, consequence)
\`\`\`

Here's the case it's built for. A treasury agent's mandate is suspended for fraud, one second after it got a perfectly good live pass. Trust on that live pass has barely faded. So if you only look at time, the transfer goes through.

Authority Freshness shrinks that window to now. Think of a bank card: a card that's still in date is refused the moment the bank blocks it.

## Step 1 - The authority publishes its state

The authority signs an \`AuthorityState\` credential. It holds the current status, plus a counter (the epoch) that only ever goes up.

Every change that matters bumps the counter, and the authority publishes the new state. For example: a fraud signal, a suspended mandate, an exposure limit broken, or an incident.

\`\`\`python
from vouch import Signer
from vouch.status.authority import sign_authority_state
from vouch.identity.root_of_trust import generate_did_key_identity

authority = Signer.from_keypair(generate_did_key_identity())   # the authority's own key

state = sign_authority_state(
    authority,
    authority_epoch=6,          # was 5; the suspension bumped it
    status="suspended",         # active | suspended | incident | exposure_breached | revoked
    valid_seconds=300,
)
# state is signed and ready to publish.
\`\`\`

If the authority's key lives outside the process (a secure element, a sidecar, a cloud KMS, or a quorum), pass a backend \`Signer\` here and the same call works. To build the credential and attach the proof yourself, \`build_authority_state\` returns the unsigned credential for \`data_integrity.build_proof\`.

\`active\` is the only status that lets an action needing state freshness go ahead.

The state is a plain VC Data Model 2.0 credential signed with \`eddsa-jcs-2022\`. So every SDK turns it into exactly the same bytes.

## Step 2 - The verifier checks the published state

The live pass records the state the vitals service checked (see Authority state in a live pass). The verifier gets the authority's current counter and status from a signed state it has checked itself. It keeps the highest counter it has seen per authority.

Name the authorities you trust, each a DID tied to its two keys. A state counts only when it verifies under the key of the DID it names as its issuer, for the assertion purpose:

\`\`\`python
from vouch.status.authority import verify_authority_state

ok, passport = verify_authority_state(state, trusted_authorities={authority.did: {
    "ed25519": authority.get_public_key_multikey(),
    "mldsa": authority.public_key_mldsa_multikey(),
}})
if ok:
    last_seen_epoch = passport.authority_epoch   # 6
    current_status = passport.status             # "suspended"
\`\`\`

## Step 3 - Gate the action on its consequence tier

A tier says how much an action matters. The tiers are \`routine\`, \`sensitive\` and \`critical\`, the same words Vouch Protocol uses for how stale a revocation check may be. So you only learn one set of words.

| Tier | What it does |
|------|--------------|
| \`routine\` | Fading trust only. Authority Freshness adds nothing. |
| \`sensitive\` | Refuse a live pass made under a counter lower than the highest one seen. Checked locally. |
| \`critical\` | The same counter rule, plus a live M-of-N co-sign read at the moment of the action. |

The gate is part of the guard engine. Here's how it fits together:

- The tiers live in the policy file (\`freshness.tiers\`), and each call names the tier it's made under.
- Each tier sets a trust threshold, whether a live session is required, and what the authority check demands (\`authority.enforceEpoch\`, \`authority.requireLiveCosign\`).
- The vitals services you trust go in \`heartbeat.vitals\`.
- What the verifier knows about the authority right now comes from an authority source you give the guard: a function that returns \`AuthorityFacts\`.

You get one decision back:


\`\`\`python
from vouch import AgentIdentity, Signer, Guard, Call, HeartbeatSession, HeartbeatVitals
from vouch.guard import AuthorityFacts
from vouch.credential import sign_live_pass
from vouch.keys import generate_identity
from vouch.status.authority import sign_authority_state

agent = AgentIdentity(persist=False)
vitals_key = Signer.from_keypair(generate_identity())
authority = Signer.from_keypair(generate_identity())

# The authority issues the agent's state at epoch 5. The agent carries it in its
# heartbeats; the vitals service trusts the authority and records it in the live pass.
state5 = sign_authority_state(authority, authority_epoch=5, subject_did=agent.did)
# Pin both keys of the authority you trust.
authorities = {authority.did: {
    "ed25519": authority.get_public_key_multikey(),
    "mldsa": authority.public_key_mldsa_multikey(),
}}
vitals = HeartbeatVitals(
    vitals_did=vitals_key.did, agent_keys=[agent], trusted_authorities=authorities
)
session = HeartbeatSession(
    subject_did=agent.did, signer=agent.signer, audience=vitals_key.did, authority_state=state5
)
result = vitals.validate(session.build_request().to_dict())
live_pass = sign_live_pass(result.live_pass, vitals_key)

RESOURCE = "https://pay.example.com/transfer"
policy = {
    "version": 1,
    "target": "invoice:42",
    # A did:key name holds one of the two keys, so the policy lists both.
    "trust": {"issuers": [agent.did], "keys": {
        who.did: {
            "ed25519": who.get_public_key_multikey(),
            "mldsa": who.public_key_mldsa_multikey(),
        }
        for who in (agent.signer, vitals_key)
    }},
    "rules": [{"did": agent.did, "allow": [{"action": "transfer", "resource": RESOURCE}]}],
    "heartbeat": {"vitals": [vitals_key.did]},
}

def authority_now(issuer, live_pass):
    # What this verifier knows right now: the authority has moved on to epoch 6.
    return AuthorityFacts(last_seen_epoch=6, current_status="active")

guard = Guard(policy, authority_source=authority_now)
credential = agent.sign(action="transfer", target="invoice:42", resource=RESOURCE)
decision = guard.check(
    credential,
    Call(action="transfer", resource=RESOURCE, tier="sensitive", live_pass=live_pass),
)

decision.allowed   # False
decision.reason    # "authority not fresh"
decision.note      # "authority_epoch_stale:seen=6,live_pass=5"
\`\`\`

When the checked status isn't \`active\`, the check fails with \`authority_status_not_active:status=suspended\` (or whatever status the authority published). A status that is not a short lowercase word shows as \`status=other\`.

Whenever you rely on authority freshness, give the guard \`current_status\` and \`last_seen_epoch\` from the checked state.

To work from the state attached to the call instead, return \`AuthorityFacts(state=state, trusted_authorities=authorities)\`. The state must verify under a trusted authority, and its fingerprint must match the live pass's \`authorityStateDigest\`.

The same credential passes a guard once. A second check of it is refused with \`credential already used\`. Sign a fresh credential for each call.

A few more details:

- \`routine\` is the default tier.
- The guard also checks the live pass's proof, validity window and subject before it uses the trust value.
- The threshold follows the tier unless the policy changes it: 0.5 for \`routine\`, 0.75 for \`sensitive\`, 0.9 for \`critical\`.
- Without an attached state, the live pass's counter counts only when the live pass records a checked state (all four authority fields). An \`authorityEpoch\` alone is the agent's own claim, and counts as no counter.

Once your policy names a vitals service in \`heartbeat.vitals\`, every tier requires a live session, and a call that carries no live pass is refused with \`no live session\`. A tier that should take calls without one says \`"requireSession": false\`, and the guard names those tiers at start-up.

To use the gate on its own, without the identity and trust checks, call it directly:

\`\`\`python
from vouch.status.authority import evaluate_authority_freshness

v = evaluate_authority_freshness(
    tier="sensitive",
    live_pass_epoch=5,
    last_seen_epoch=6,
)
v.allow   # False
v.reason  # "authority_epoch_stale:seen=6,live_pass=5"
\`\`\`

An unknown tier is treated as \`critical\`. A missing counter on either side is refused: \`authority_epoch_unknown:live_pass=?,seen=9\`.

Epochs are whole numbers from 0 to 2^53 - 1. A guard refuses a live pass epoch outside that range with \`authority_epoch_unknown\`. The functions that evaluate freshness directly refuse it with an error: \`ValueError\` in Python, \`RangeError\` in TypeScript, an error return in Go, and a \`Result\` in Rust.

The reason codes are exactly the same in every language, so an audit log reads the same whichever SDK wrote it. The shared test file in \`test-vectors/authority-state/\` pins them.

## Local check vs. live check

Know which of your actions needs a network call:

- \`routine\` and \`sensitive\` are checked **locally**. The verifier compares two numbers it already holds. Nothing is fetched at the moment of the action, so these tiers work on a verifier with no network.
- \`critical\` goes further. When the safe window is close to zero, a cached counter isn't good enough: the authority could have changed state since the last refresh. So the verifier trusts no cached counter. It asks an M-of-N quorum for a live co-sign, made at the moment of the action and tied to it by a nonce (a one-time random challenge).

## Step 4 - The live co-sign for critical actions

1. The verifier sends a nonce.
2. The quorum signs the authority's current state together with that nonce.
3. The verifier checks the signature and feeds the result into the gate.

The quorum has to be reachable and willing to sign at that instant. That's what makes it a true reading of the authority's state at the moment of the action.

\`\`\`python
import uuid
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from vouch import AgentIdentity, Signer, Guard, Call, HeartbeatSession, HeartbeatVitals
from vouch.guard import AuthorityFacts
from vouch.keys import generate_identity
from vouch.status.authority import build_live_authority_cosign, verify_live_authority_cosign
from vouch.credential import sign_live_pass

agent = AgentIdentity(persist=False)
vitals_key = Signer.from_keypair(generate_identity())
vitals = HeartbeatVitals(vitals_did=vitals_key.did, agent_keys=[agent])
session = HeartbeatSession(subject_did=agent.did, signer=agent.signer,
                           audience=vitals_key.did, authority_epoch=6)
live_pass = sign_live_pass(vitals.validate(session.build_request().to_dict()).live_pass, vitals_key)

group_key = Ed25519PrivateKey.generate()          # stands in for the quorum's group key
nonce = uuid.uuid4().hex                          # the verifier's challenge
cosign = build_live_authority_cosign(
    authority_did="did:web:treasury.example.com",
    authority_epoch=6,
    status="active",
    nonce=nonce,
    sign=group_key.sign,                          # in production: threshold_signer.sign
)
res = verify_live_authority_cosign(cosign, group_key.public_key(), expected_nonce=nonce, max_age_seconds=30)
print(res.ok)

RESOURCE = "https://pay.example.com/transfer"
policy = {
    "version": 1,
    "target": "invoice:42",
    # A did:key name holds one of the two keys, so the policy lists both.
    "trust": {"issuers": [agent.did], "keys": {
        who.did: {
            "ed25519": who.get_public_key_multikey(),
            "mldsa": who.public_key_mldsa_multikey(),
        }
        for who in (agent.signer, vitals_key)
    }},
    "rules": [{"did": agent.did, "allow": [{"action": "transfer", "resource": RESOURCE}]}],
    "heartbeat": {"vitals": [vitals_key.did]},
}
guard = Guard(policy, authority_source=lambda issuer, live_pass: AuthorityFacts(
    live_pass_epoch=6, last_seen_epoch=6, current_status="active", live_cosign_ok=res.ok))

credential = agent.sign(action="transfer", target="invoice:42", resource=RESOURCE)
decision = guard.check(
    credential,
    Call(action="transfer", resource=RESOURCE, tier="critical", live_pass=live_pass),
)
print(decision.allowed, decision.reason)   # True None
\`\`\`

An ordinary Ed25519 key stands in for the quorum's group key here. In production, wire a \`vouch.identity.threshold\` signer's \`sign\` into \`build_live_authority_cosign\`.

The combined co-sign is an ordinary Ed25519 signature. So the verifying side needs no threshold-signing code of its own.

\`verify_live_authority_cosign\` refuses:

- a replayed nonce
- a co-sign older than \`max_age_seconds\` (30 by default)
- a co-sign dated in the future
- any status other than \`active\`

## Across the SDKs

The \`AuthorityState\` credential, the counter rule and the tier check ship in the Rust core, and in the Python, TypeScript, Go and WASM bindings. All are signed with \`eddsa-jcs-2022\` and pinned by one shared test file.

In every binding, verify ties the proof to the issuer and the assertion purpose, and epochs are whole numbers from 0 to 2^53 - 1. Go's \`EvaluateAuthorityFreshness\` takes the current status as a \`*string\` (nil when unknown). The WASM \`evaluateAuthorityFreshness\` throws on an epoch outside that range.

The names follow each language's habits:

- Python and Rust: \`build_authority_state\` and \`evaluate_authority_freshness\`
- TypeScript: \`buildAuthorityState\` and \`evaluateAuthorityFreshness\`
- Go: \`BuildAuthorityState\` and \`EvaluateAuthorityFreshness\`

The live co-sign builder and verifier ship in the Python SDK.

## Choosing a tier

- Read-only queries, status checks, telemetry: \`routine\`.
- Anything that writes, spends inside a budget, or touches regulated data: \`sensitive\`. It costs you one number comparison.
- Moving money, a commitment you can't undo, a physical move: \`critical\`. Make sure your quorum is actually reachable wherever you enforce it.

See [the Authority Freshness design note](https://github.com/vouch-protocol/vouch/blob/main/docs/authority-freshness.md) for the full write-up, and try it as the verifier in the [authority freshness demo](/demos/authority-freshness/).

## Try it yourself {#try-authority-freshness}

The [authority freshness demo](/demos/authority-freshness/) shows this step by step in your browser. To do the same on your own machine, install with \`pip install vouch-protocol\`, then save this as a file and run it with Python. It's [examples/demos/authority-freshness.py](https://github.com/vouch-protocol/vouch/blob/main/examples/demos/authority-freshness.py), which runs on every change to the repo.

{{demo-snippet:authority-freshness}}
`,
      },
      {
        id: 'live-cosign',
        title: 'Live co-sign for serious actions',
        summary:
          'Have the authority sign its current state at the moment of one action, and check it anywhere.',
        body: `

This guide helps you protect your most serious actions, such as moving a large sum. Use it when a saved "all is well" from the authority is not enough.

## How it works

The authority is whoever stands behind your agent. Its group signs its current state at the moment of one action.

1. The verifier makes a fresh **nonce**, a value used only once.
2. The authority's group signs its state with that nonce, right now. The state holds its counter (the epoch) and its status, such as \`active\` or \`suspended\`.
3. The verifier checks it with the group's public key.

The verifier accepts a co-sign only when the nonce matches, it is at most 30 seconds old, the group's key signed it, and the status is \`active\`. An old co-sign cannot be used again, because its nonce no longer matches.

You pass your own signing function. So the group key can be a threshold key, where 2 of 3 people must sign.

## In Python

\`\`\`python
import uuid

from vouch.identity.threshold import ThresholdSigner, generate_key
from vouch.status.authority import (
    build_live_authority_cosign,
    verify_live_authority_cosign,
)

# The authority's group: any 2 of its 3 people can sign.
group = generate_key(2, 3)
two_people = ThresholdSigner(group.shares[:2], group.group_public_key)

nonce = uuid.uuid4().hex          # the verifier makes this for one action

cosign = build_live_authority_cosign(
    authority_did="did:web:treasury.example.com",
    authority_epoch=7,
    status="active",
    nonce=nonce,
    sign=two_people.sign,
)

group_key = group.group_public_key.public_key_multikey
result = verify_live_authority_cosign(cosign, group_key, expected_nonce=nonce)
print(result.ok, result.reason)

# The same co-sign, offered for the next action.
again = verify_live_authority_cosign(cosign, group_key, expected_nonce=uuid.uuid4().hex)
print(again.ok, again.reason)
\`\`\`

It prints:

\`\`\`text
True live co-sign fresh and valid
False cosign_nonce_mismatch
\`\`\`

## In TypeScript

(new in 5.0.0)

\`\`\`typescript
import * as crypto from 'crypto';
import { buildLiveAuthorityCosign, verifyLiveAuthorityCosign } from '@vouch-protocol-official/sdk';

// Stands in for your group's key: made from 32 random bytes, safe to export on Node 20.
const groupKey = crypto.createPrivateKey({
  key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), crypto.randomBytes(32)]),
  format: 'der',
  type: 'pkcs8',
});
const group = { privateKey: groupKey, publicKey: crypto.createPublicKey(groupKey) };
const nonce = crypto.randomUUID();

const cosign = await buildLiveAuthorityCosign(
  { authorityDid: 'did:web:treasury.example.com', authorityEpoch: 7, nonce },
  (bytes) => new Uint8Array(crypto.sign(null, bytes, group.privateKey)),
);
const result = verifyLiveAuthorityCosign(cosign, group.publicKey, { expectedNonce: nonce });
console.log(result.ok); // true
\`\`\`

## In other languages

| Language | Make | Check |
|---|---|---|
| Go | \`signer.BuildLiveAuthorityCosign\` | \`signer.VerifyLiveAuthorityCosign\` |
| Rust | \`authority_state::build_live_cosign\` | \`authority_state::verify_live_cosign\` |
| C++ | \`vouch::build_live_authority_cosign\` | \`vouch::verify_live_authority_cosign\` |
| .NET | \`LiveCosign.Build\` | \`LiveCosign.Verify\` |
| Java | \`LiveCosign.build\` | \`LiveCosign.verify\` |
| Swift | \`LiveCosign.build(authority:epoch:status:nonce:created:sign:)\` | \`LiveCosign.verify(_:groupPublicKey:expectedNonce:maxAgeSeconds:now:)\` |

## Require it in your policy

The \`critical\` tier asks for a live co-sign. You can also set \`authority.requireLiveCosign\` on a tier in the \`freshness\` part of the policy file.

When your verifier has checked a co-sign, pass the answer to the guard in your authority source: \`AuthorityFacts(last_seen_epoch=..., current_status=..., live_cosign_ok=result.ok)\`. A call that needs a co-sign and has none is refused with \`live_cosign_required:tier=critical\`.

## When a co-sign is refused

| Reason | What it means |
|---|---|
| \`cosign_nonce_mismatch\` | It was made for another action. Ask for a new one. |
| \`cosign_stale\` | It is too old. Ask for a new one. |
| \`cosign_signature_invalid\` | The group's key did not sign it. |
| \`cosign_status_not_active\` | The authority says its status is not \`active\`. |
| \`cosign_malformed\` | It is not a complete co-sign. |

See [Authority freshness](/help/#authority-freshness) for the counter and the tiers.
`,
      },
    ],
  },
  {
    id: 'records',
    title: 'Records and reputation',
    aliases: ['budgets-limits-audit', 'pacing-profile'],
    description:
      'Keep a log nobody can quietly edit. Prove a track record that was locked in before the results came in. Score reputation from signed receipts anyone can check.',
    articles: [
      {
        id: 'audit-trails',
        title: 'Audit trails',
        summary:
          'Every guard keeps a log of its decisions. See where it is, read it, change it, and spot it when someone edits it.',
        body: `
## Every guard records by itself (new in 5.0.0)

Yes, it is automatic. Each guard writes one entry for each decision, allowed or
refused, before the answer goes back to the caller. Guards in all 8 SDKs and
the MCP guard (Python and npm) do it.

**Where.** \`vouch-audit.jsonl\`, next to the policy file, in the same folder as
the stop list \`vouch-revoked.json\`. With rules written in code and no policy
file, it is in the current folder.

**The file.** One JSON line for each decision. Each line holds the hash (a
fingerprint) of the one before it, so a changed or missing line shows. Several
server processes can share one file. They take turns through a lock file,
\`vouch-audit.jsonl.lock\`.

**An entry holds** the time, the agent's DID, the tool or route, what it acts on,
the decision (\`allowed\` or \`denied\`), the reason for a refusal, the credential's
id and the policy's id (a SHA-256 of the policy). It never holds the call's
arguments, a request body or secrets. For an MCP tool with no resource template,
what it acts on is left out, because it would be the arguments.

\`\`\`json
{"seq": 0, "timestamp": "2026-12-27T09:14:05Z", "action": "delete_file", "actor": "did:key:z6Mk...", "resource": "reports/q3.csv", "decision": "denied", "metadata": {"policyId": "sha256:9f2c4b7e...", "verified": true, "reason": "no matching rule", "credentialId": "urn:uuid:3f8a1c2e-..."}, "prev_hash": "0000...", "entry_hash": "227f3e77..."}
\`\`\`

**Read it** with \`vouch history did:key:z6Mk...\`. No flags are needed. It looks
next to the policy a server there would load (\`VOUCH_POLICY\` or
\`./vouch-policy.json\`), else in the current folder. \`vouch policy check --show\`
prints where a guard records.

**Change it** in the policy file:

- \`"audit": false\` turns it off.
- \`"audit": {"file": "logs/audit.jsonl"}\` uses that file. A path that is not
  whole is read from the policy file's folder.
- \`"audit": {"required": true}\` refuses a call whose entry could not be
  written, with the reason \`audit not written\`. Use it for strict compliance.
  A required trail also waits until each entry is saved to disk before the
  caller gets the answer, so each call takes a few milliseconds longer.
  Without \`required\`, the guard hands each entry to the system, which saves
  it to disk soon after.
- They combine: \`"audit": {"file": "logs/audit.jsonl", "required": true}\`.

Or in code, which wins over the policy:

| SDK | Turn it off | Use another file, and require it | Where it records |
|---|---|---|---|
| Python | \`Guard(policy, audit=False)\` | \`audit={"file": "logs/audit.jsonl", "required": True}\` | \`guard.audit_path\` |
| TypeScript | \`new Guard(policy, { audit: false })\` | \`{ audit: { file: 'logs/audit.jsonl', required: true } }\` | \`guard.auditPath\` |
| Rust | \`GuardOptions::new().audit(Audit::off())\` | \`Audit::file("logs/audit.jsonl").required()\` | \`guard.audit_path()\` |
| Go | \`signer.WithAudit(signer.Audit{Off: true})\` | \`signer.Audit{File: "logs/audit.jsonl", Required: true}\` | \`g.AuditPath()\` |

C++, .NET, Java and Swift have the same option. In Python, \`audit=\` also takes a path or an \`AuditTrail\`.

**At start** the guard logs one line (logger \`vouch.audit\`, INFO):

\`\`\`text
Vouch Protocol records every decision in /srv/app/vouch-audit.jsonl. To change it, set "audit" in the policy file. To read it: vouch history <DID>.
\`\`\`

**A warning at start.** If the default place cannot be written, for example in a
read-only container, the guard keeps serving and warns once:

\`\`\`text
Vouch Protocol cannot record decisions in <path> (<reason>). Name a folder it can write with "audit": {"file": "..."} in the policy file, or turn recording off with "audit": false.
\`\`\`

If a file you named cannot be written, the guard refuses to start, with the same
message.

**The agent's side.** The agent keeps its own flight recorder. The server's trail
is the server owner's record, because an agent's record of itself proves little.

## Keep your own trail

You can also write your own events to a trail.

This guide helps you keep a record of what your agents did that nobody can quietly change later. Use it when you may one day need to show exactly what happened, to an auditor or to yourself.

An audit trail is a log you only ever add to. Each entry holds a fingerprint (hash) of the entry before it. So if someone changes or removes an entry in the middle, the chain breaks. Think of pages in a bound notebook: tear one out and the gap shows.

Install with \`pip install vouch-protocol\`.

\`\`\`python
import os, tempfile
from vouch import Signer
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.accountability.audit_trail import (
    AuditTrail, signed_head, signed_export, verify_export, load_trail, verify_against_head,
)

signer = Signer.from_keypair(generate_did_key_identity())
path = os.path.join(tempfile.mkdtemp(), "audit.jsonl")

trail = AuditTrail(path)
trail.append("payment.approved", actor=signer.did, resource="invoice:42", decision="allow")
trail.append("payment.approved", actor=signer.did, resource="invoice:43", decision="allow")

trail = AuditTrail(path)                  # reopening verifies the file and continues from its head
trail.append("payment.denied", actor=signer.did, resource="invoice:44", decision="deny")
print(len(trail), trail.verify())         # 3 (True, None)

head = signed_head(trail, signer)         # store this where the writer cannot edit it
export = signed_export(trail, signer)
print(verify_export(export, signer))      # (True, [])

# Someone cuts the last entry off the file.
lines = open(path).read().splitlines()
open(path, "w").write("\\n".join(lines[:-1]) + "\\n")

print(load_trail(path).verify())                                            # (True, None)
print(verify_against_head(load_trail(path).entries, head, signer))          # (False, ['truncated'])
\`\`\`

What to know:

- **Other languages.** TypeScript, Go, Rust, C++, .NET, Java and Swift keep the same trail, with the same checks. Writers in every language take turns through a lock file next to the trail, \`audit.jsonl.lock\`, so a TypeScript writer and a Python writer can share one trail. Containers that share a computer name but not process numbers cannot tell whose lock it is, so give each trail one writer process, or keep its writers in one container.
- **Reopening.** Opening a path that already holds a trail checks it and carries on from its last entry. A file that doesn't check out raises \`ValueError\`.
- **Other writers.** Before each append, the writer checks whether the file changed since its last write (its inode, size, times and last line). It reads it again only when it did. It takes on entries another writer added. If the file was cut short, rewritten or forked behind its back, it refuses with \`ValueError\` and writes nothing.
- **The file itself.** The path must name a regular file. A symbolic link at the path is refused with \`ValueError\`. So is another file put there after the trail was opened, unless it holds every entry this writer knows. On POSIX the file must also have exactly one hard link and belong to the user running the writer. That's checked at open and at every append.
- **A program that stops in the middle of a write (new in 5.1.0).** It holds no one up. The next writer makes a fresh copy of the trail, puts it in the place of the old file and goes on there, so nothing the stopped program still writes can reach the trail. No entry is lost or written twice. A tool that follows the file has to open it again then. Update every program that writes one trail together: one of version 5.0.0 does not expect such a copy and may stop with an error.
- **A trail opened during a copy (new in 5.1.0).** Its last line is not certain yet, because the copy may lack it. Until this writer adds its first entry, that one line may differ, and no other. Anyone who can write to the trail's folder could put a copy file there to cause this, so keep the folder to its writers. A signed head is what proves the trail.
- **Parent folders.** Only the last part of the path is checked. A symbolic link in a parent folder is followed, so keep the trail in a folder only its writer can change.
- **Exact lines.** Every line must be exactly the line the writer writes for its entry. A line with an extra key, a key given twice, or any other change of form is refused with \`ValueError\` (\`entry_malformed\`), even when the hash chain would still check out.
- **After a crash.** A crash in the middle of a write can leave a torn last line, and then the file no longer opens. \`truncate_torn_tail(path)\` cuts that line off and returns how many bytes it removed. It never runs by itself.
- **Cut from the end.** A shorter chain still checks out on its own, so the log alone can't show that entries were cut from its end. A signed head can. \`signed_head\` signs the entry count and the last entry's hash. Keep it somewhere the writer can't rewrite. \`verify_against_head\` then reports \`truncated\` or \`head_mismatch\`. A head covers the trail as it was when the head was signed, so check with the newest head you have. To check on open, pass \`head=\` and \`head_public_key=\` to \`AuditTrail(path, ...)\`.
- **Safe writes.** New files are owner-only (mode 0600). Appends take a file lock, on Windows too, and each entry is flushed to disk. A program that reads the trail waits for a write to finish, so it only sees whole entries.
- **What an entry holds.** The action, actor, resource, decision and timestamp are text. The metadata is a dict of JSON values, up to 124 levels deep. The trail keeps its own copy of it. Anything else is refused before it is written.
- **Very large amounts.** Write a whole number past 64 bits, such as an amount in wei, as text: \`metadata={"wei": "100000000000000000001"}\`.
- **Export.** \`signed_export\` covers the whole trail with one proof. \`verify_export\` returns \`(ok, reasons)\`, with reasons such as \`chain_broken_at_seq:2\`, \`head_mismatch\` or \`entry_malformed:1\`. The key can be a Multikey string, a JWK or a key object. It's the key of the party the export names. The same holds for a tree head, an outcome record and a human-oversight attestation: the proof has to come from the party the record names, or you get a reason such as \`proof_not_by_issuer\`.
- **Human review.** A human-oversight attestation (\`build_human_oversight_attestation\`) records that its signer named a reviewer and a decision. On its own, it doesn't show that the named person reviewed the action. Check one with \`verify_human_oversight_attestation(attestation, key)\`, with its issuer's key.
## Send a trail to BigQuery {#audit-export}

\`vouch audit export\` checks the trail first, then writes two files you can load into BigQuery. A trail that was changed is refused, and nothing is written.

\`\`\`bash
vouch audit export audit.jsonl --format bigquery --out actions
bq load --source_format=NEWLINE_DELIMITED_JSON mydataset.actions actions.ndjson actions.schema.json
\`\`\`
`,
      },
      {
        id: 'accountability-languages',
        title: 'Records in every language',
        summary:
          'Audit trails, outcome commits, history and waiting, in eight languages.',
        body: `
This guide helps you keep the same records from any language. Use it when your agents are not written in Python.

## What you can do

TypeScript, Go, Rust, C++, .NET, Java and Swift keep the same audit trail as Python, commit to an outcome before an action, read an agent's history, pass on a permission with limits, and make a big action wait so a person can stop it. They can also check the reasons given for an action.

\`\`\`python
from vouch.accountability.audit_trail import AuditTrail

trail = AuditTrail("audit.jsonl")
trail.append("payment.approved", actor=agent.did, resource="invoice:42", decision="allow")
print(trail.verify())
\`\`\`

\`\`\`typescript
import { AuditTrail } from '@vouch-protocol-official/sdk';

const trail = new AuditTrail('audit.jsonl');
trail.append({ action: 'payment.approved', actor: did, resource: 'invoice:42', decision: 'allow' });
\`\`\`

## The names

| What | Python | TypeScript | Go | Rust | C++ | .NET | Java and Swift |
|---|---|---|---|---|---|---|---|
| Audit trail | \`AuditTrail\` | \`AuditTrail\` | \`signer.AuditTrail\` | \`sdk::AuditTrail\` | \`vouch::AuditTrail\` | \`AuditTrail\` | \`AuditTrail\` |
| Commit to an outcome | \`commit_outcome\` | \`commitOutcome\` | \`signer.CommitOutcome\` | \`sdk::commit_outcome\` | \`vouch::commit_outcome\` | \`Accountability.CommitOutcome\` | \`Accountability.commitOutcome\` |
| Make an action wait | \`commit_intent\` | \`commitIntent\` | \`signer.CommitIntent\` | \`sdk::commit_intent\` | \`vouch::commit_intent\` | \`Reasoning.CommitIntent\` | \`Reasoning.commitIntent\` |
| Limits on a permission | \`verify_capability\` | \`verifyCapability\` | \`signer.VerifyCapability\` | \`sdk::verify_capability\` | \`vouch::verify_capability\` | \`Reasoning.VerifyCapability\` | \`Reasoning.verifyCapability\` |

Writers in every language take turns through a lock file next to the trail, so a TypeScript writer and a Python writer can share one file. The details are in [Audit trails](/help/#audit-trails).

New in 5.0.0: these records outside Python.
`,
      },
      {
        id: 'agent-history',
        title: 'One agent\'s history',
        summary:
          'See everything one agent did in a single timeline, with every record checked.',
        body: `
This guide helps you piece together what one agent did. Use it when something went wrong and you need the full story.

The records are there, but they're spread out:

- The audit trail has its tool calls.
- The flight recorder has its log.
- A transparency log has its receipts.
- The grants it gave and got are in files.
- A heartbeat vitals service holds its sessions, any revocation, and any proof that its key was copied.

\`vouch history\` reads them all for one agent DID, checks every record, and lays them out in one timeline.

\`\`\`bash
vouch history did:key:z6Mk... \\
  --audit-trail audit.jsonl --audit-head audit-head.json --audit-head-key z6Mk... \\
  --flight-recorder ~/.vouch/logs/flight_recorder.log \\
  --transparency receipts.jsonl \\
  --grants ./grants \\
  --vitals-dir ~/.vouch/vitals \\
  --live-passes live_passes.json
\`\`\`

Every source is optional, and each can be given more than once. With no source named, it reads the audit trail a guard here writes by default, the flight recorder log and the vitals service's data folder from their usual places, when they exist. Add \`--json\` for JSON instead of a table.

## What counts as checked

A record is marked ok only when it checks out against something you vouch for.

Why? Anyone can make a did:key and sign with it, and anyone can write a fresh hash chain. So a DID or a chain on its own proves nothing about who wrote a record.

- **Signers you trust.** Pass the key of each grant issuer, vitals service or other signer you trust with \`--key DID=KEY\` (a Multikey or a JWK). A grant or live pass from a signer you didn't name is shown as unchecked.
- **The agent itself.** The agent's own did:key is checked from the DID itself, because only the agent holds that key.
- **Two signatures.** An audit head and a log's tree head need both. For ones made with an older version, add \`--no-require-post-quantum\`.
- **Post-quantum signers.** For a signer of grants, log entries or sessions that signs with a post-quantum proof set, also pass its ML-DSA-44 key with \`--key DID=mldsa:MULTIKEY\` (the \`publicKeyMultibase\` of that key in its DID document). Without it, history can't know a post-quantum proof was expected. A proof set is then shown as unchecked, and one cut down to its Ed25519 proof looks like an ordinary signed record. With the key, the whole proof set is checked. A grant, log entry or session opening from that signer with no ML-DSA-44 proof fails with \`post_quantum_proof_missing\`.
- **Audit trails.** Pass the signed head its keeper made with \`--audit-head\`, and the keeper's key with \`--audit-head-key\` (or the keeper's DID with \`--audit-head-signer\` and its key with \`--key\`). The n-th \`--audit-head\` goes with the n-th \`--audit-trail\`. A head the agent signed itself never counts.
- **Transparency logs.** Pass the log's key with \`--log-key\`.

## Reading the result

Every record gets one of four marks:

- **ok**: its check passed.
- **FAILED**, with a reason: its check ran and failed. Such a record is shown, never hidden, because an edited or forged record is exactly what you're looking for.
- **unchecked**, with a reason: nothing here can vouch for it. Usually no key was given for its signer, or no signed head covers an audit entry.
- **unsigned**: the format has no signature or hash to check, such as a flight recorder line. It's shown as written.

In an audit trail:

- An edited entry fails with \`hash_mismatch\`, and every entry after it is marked \`after_broken_link\`.
- A deleted entry shows up as \`sequence_broken\`.
- A trail cut short shows up as \`truncated\`.
- A rewritten end shows up as \`head_mismatch\`.
- A line that can't be read at all is shown as a failed record too, because dropping it could hide the record you need.

An old live pass or grant is history, so its expiry isn't a failure. Only its signature is checked.

The command never goes to the network. It never copies call arguments, keys or proof values into the timeline. It exits with 1 when any record failed its check, so a script can stop on it, and with 2 on bad input.

## In code

\`\`\`python
from vouch.accountability.history import build_history, render_table

records = build_history(
    did,
    audit_trails=["audit.jsonl"],
    audit_heads=["audit-head.json"],
    audit_head_key="z6Mk...",
    vitals_dirs=["/data/vitals"],  # from 5.0.0
    keys={"did:web:boss.example.com": "z6Mk..."},
    mldsa_keys={"did:web:boss.example.com": "u..."},
)
print(render_table(did, records))
\`\`\`

\`history_json(did, records)\` gives the same timeline as one JSON object, with a count for each mark.

A source on its own can't prove it's complete, or who wrote it. That's what the signed head of an audit trail is for: keep it somewhere the trail's writer can't change.

Vitals service journals and revocation lists are the vitals service's own files, with no signature. Trust them as far as you trust the machine they came from.
`,
      },
      {
        id: 'outcome-evidence',
        title: 'Proving a track record',
        summary:
          'Lock in a prediction before the result is known, settle it later, and prove you never changed it.',
        body: `
This guide helps an agent build a track record people can trust. Use it when your agent makes calls (predictions, verdicts, recommendations) and you want to prove later that it got them right, without anyone having to take your word for it.

## What it is

Think of writing your prediction on paper and sealing it in an envelope before the match starts. Afterwards, someone else opens it and writes down the score.

Identity proves who acted. Outcome evidence proves two more things about an agent's call:

- It was locked in a fingerprint (digest) the agent can't change later.
- It was settled by someone the agent doesn't control.

With a timestamp anchor the verifier has checked, it also proves the call was locked in before the result was known. It ships as \`vouch.accountability\`.

There are two credentials:

- \`OutcomeCommitmentCredential\`: the call, locked in and signed before the outcome. It carries a salted SHA-256 digest of the claim. So the call can stay private until settlement, yet it's provably fixed.
- \`OutcomeAttestationCredential\`: the settlement, signed by whoever saw the result. That can be a neutral third party. It reveals the call and ties the real outcome back to the commitment.

## Commit the verdict before the outcome

\`\`\`python
from vouch import Signer
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.accountability.outcomes import commit_outcome, verify_commitment_reasons

agent = Signer.from_keypair(generate_did_key_identity())

commitment, secret = commit_outcome(
    agent,
    claim={"asset": "XYZ", "direction": "up", "horizon": "2026-07-01"},
    settlement={
        "method": "market-settlement",
        "locator": "https://example.com/markets/42",
        "resolutionCriteria": "settled price at expiry versus strike",
    },
    private=True,  # publish only the digest; keep \`secret\` to settle later
)

ok, subject, reasons = verify_commitment_reasons(commitment, agent)
# ok is True and reasons is []
\`\`\`

Keep \`secret\` (the claim and salt). You need it to settle a private commitment later.

## Settle it once the result is known

\`\`\`python
from vouch.accountability.outcomes import attest_outcome, verify_attestation_reasons

settler = Signer.from_keypair(generate_did_key_identity())   # may be a third party

# the settler checks the commitment (verify_commitment, with the committer's key),
# observes the result and binds it to the commitment
attestation = attest_outcome(
    settler,
    commitment=commitment,
    outcome={"result": "up", "evidence": "https://example.com/markets/42/settle"},
    secret=secret,
    matches=True,
)

ok, subject, reasons = verify_attestation_reasons(
    attestation,
    settler,
    commitment=commitment,                                    # always pass it as a third party
    committer_public_key=agent,
)
# ok is True and reasons is []
\`\`\`

A third-party verifier passes \`commitment=\` and \`committer_public_key=\`. With them, verification:

1. Compares the digest, the subject, the cited credential id, the issuer and the commit time against the commitment you hold.
2. Checks the commitment's own proof.
3. Refuses a settlement dated before its commitment.

Without them, it checks the settler's proof, and that the revealed claim matches the digest the attestation cites. Pass \`committer_public_key\` to check the signature on the commitment. For a \`did:key\` committer, the key in its DID is used when you pass none. For any other committer, such as a \`did:web\`, \`commitment=\` with no key is never a yes: the reason is \`committer_public_key_required\` once everything else holds.

The proof on each record must name a key of the party in its \`issuer\`. Check each record with the key of the party it names. Write a whole number past 64 bits in a claim or an outcome as text.

\`verify_commitment\` and \`verify_attestation\` return \`(ok, subject)\`. The \`_reasons\` versions also return the reasons, such as \`proof_invalid\`, \`reveal_digest_mismatch\`, \`digest_mismatch\` or \`settled_before_committed\`. A wrong settler key gives \`proof_invalid\`. Badly formed signed input gives a reason, never an exception.

## What the record shows

- **The claim is fixed.** The digest covers it, so it can't change after commit time. In private mode, only the digest is public until settlement.
- **The time needs an outside witness.** The committer sets the signed \`validFrom\` itself, so on its own it's only the committer's word. "Made before the outcome" holds when the commitment carries a third-party timestamp anchor (\`timestamp_anchor(...)\`) that the verifier has checked, and the stamped time is before the settlement time.
- **No settling early.** Verification refuses any settlement timestamped before its commitment.
- **Losses count too.** A track record is complete when its ledger publishes every commitment, losses as well as wins. Weigh a record by whether its ledger does (\`accountability_pointer(publishes_losses=...)\`).
- **Public claims aren't salted.** A public claim is shown in the clear, so its commitment is unsalted. A public claim next to a salted digest is refused.

## Where it sits

This is the evidence for each single call, underneath reputation. Vouch Protocol reputation adds up settled attestations and other signed receipts into a score anyone can recompute (see Evidence-Backed Reputation below).

Full demo: \`python examples/accountability_demo.py\`. Defensive disclosure: PAD-071.
`,
      },
      {
        id: 'reputation',
        title: 'Reputation',
        summary:
          'Keep a score for each agent, and compute it from signed receipts so anyone can check it.',
        body: `
This guide helps you keep a reputation score for each agent and decide how much to trust it. Use it when many agents call your service and you want the ones with a good record to get more room.

## What the engine does

\`vouch/profiles/reputation/engine.py\` keeps a whole-number score for each DID. Think of a driver's record: good trips add a little, incidents take away more, and an old record slowly fades back to average.

The score moves like this:

- Each action changes it: success \`+1\`, failure \`-2\`. You set how much a slash (a penalty) or a boost is worth.
- After 7 days with no activity, it drifts back toward the starting point (default \`base=50\`, rate \`0.1/day\`).
- The score puts the agent in a tier:
  - \`exceptional\` for score ≥ 90
  - \`trusted\` for ≥ 75
  - \`neutral\` for ≥ 50
  - \`cautionary\` for ≥ 25
  - \`untrusted\` otherwise

A slash or a boost takes a finite number, such as \`5\` or \`2.5\`. Infinity or NaN (not a number) is refused with a \`ValueError\`. An amount that is not an int or a float, such as \`True\`, is refused with a \`TypeError\`. Nothing is saved when an amount is refused.

## When the store cannot answer

A read raises \`ReputationStoreError\` when the store cannot answer. For example, Redis is down, or it holds a value the store did not write. You get an error, never a neutral score in place of an unknown one. Catch it where you read a score, and treat the agent as one you do not know yet. (\`ReputationStoreError\` is new in 5.0.0; not in 4.4.1.)

\`\`\`python
from vouch.profiles.reputation.engine import ReputationStoreError

try:
    score = await engine.get_score(did)
except ReputationStoreError:
    score = None  # unknown, so give this agent the least room
\`\`\`

## Memory backend (dev)

\`\`\`python
from vouch.profiles.reputation.engine import ReputationEngine, MemoryReputationStore

engine = ReputationEngine(store=MemoryReputationStore())
\`\`\`

## Redis backend (single-region production)

Install the extra first: \`pip install "vouch-protocol[redis]"\`.

\`\`\`python
import redis.asyncio as redis
from vouch.profiles.reputation.engine import ReputationEngine, RedisReputationStore

engine = ReputationEngine(store=RedisReputationStore(redis.Redis(host="prod", port=6379)))
\`\`\`

## Kafka backend (event-sourced)

\`\`\`python
import redis.asyncio as redis
from aiokafka import AIOKafkaProducer
from vouch.profiles.reputation.engine import ReputationEngine, KafkaReputationStore

engine = ReputationEngine(store=KafkaReputationStore(
  kafka_producer=AIOKafkaProducer(bootstrap_servers="kafka:9092"),
  redis_client=redis.Redis(host="prod", port=6379),
  topic="vouch-reputation-events",
))
\`\`\`

Reputation events are added to the topic, and scores are read from Redis. Run \`KafkaReputationConsumer\` as a separate worker to copy the topic into Redis. Other services can replay the topic to rebuild the state, run analytics, or feed an auditor.

## Shared across organizations

To share reputation between several organisations, write your own store on \`ReputationStoreInterface\` (\`get_score\`, \`set_score\`, \`add_event\`, \`get_events\`, \`get_stats\`) for the service you share. Pass it to \`ReputationEngine(store=...)\`. The SDK doesn't include a hosted or HTTP store.

## Your own scoring

The Specification leaves the exact scoring method up to you. The engine here is a reference you can use as is. To score your own way, write your own \`ReputationStoreInterface\`.

## Evidence-backed reputation {#reputation-evidence}

### What it is

Here the score isn't a number a server tells you. It's worked out from signed receipts, each tied to a real interaction with the agent. Anyone can run the same public formula on the same receipts and get the same number.

So you trust the signatures and the math, not a server's stored number.

### The signals (objective first)

- The service the agent acted on signs the result of an action (a StateReceipt).
- A settled prediction signs whether it came true (an OutcomeAttestationCredential).
- An authority signs a violation (a PenaltyReceipt).
- A human review (a ReviewCredential) counts only when it's tied to proof the reviewer used the agent, and it carries little weight.

### How it works

1. A ReputationLedger checks each receipt before taking it in, and keeps them in a Merkle log (a log anyone can check entries against). So you can recompute the score from the receipts and inclusion proofs yourself, instead of trusting the registry's signed snapshot.
2. \`evaluate_reputation\` decides about one subject (pass its DID as subject) against your policy: a minimum overall score, minimums per dimension, and how fresh the receipts must be.
3. A signed snapshot is checked against the issuer key, the subject and its validity window. A plain score dict is accepted only with \`allow_unsigned=True\`.
4. \`build_reputation_proof\` proves the agent clears a threshold without revealing its score.
5. \`apply_resolution\` drops a receipt an arbiter has ruled invalid, including one that reaches the ledger after the ruling.

### When a proof or snapshot counts

A signed threshold proof or snapshot counts only between its dates, \`validFrom\` and \`validUntil\`. Too early or too late, \`verify_reputation_proof\` and \`verify_reputation_credential\` refuse it and return \`(False, None)\`. One with no \`validUntil\` has no end, so give \`valid_seconds\` when you build one.

Both checks take two new options:

- \`at=\` checks the dates at another moment (an aware datetime), such as the day you got a snapshot you kept as a record. The default is now.
- \`clock_skew_seconds=\` says how far the issuer's clock may differ from yours, a whole number from 0 to 120. The default is 30, as elsewhere in the SDK.

\`evaluate_reputation\` gives a snapshot the same 30 seconds, so the two checks agree.

\`registry_signer\` stands for both keys of the registry. To check from outside, give its two public keys: \`registry_pub, mldsa_public_key=registry_mldsa\`.

\`\`\`python
from vouch.profiles.reputation.ledger import verify_reputation_credential
from vouch.profiles.reputation.portability import verify_reputation_proof

ok, assertions = verify_reputation_proof(proof, registry_signer, audience=verifier_did)
ok, subject = verify_reputation_credential(snapshot, registry_signer)
ok, subject = verify_reputation_credential(snapshot, registry_signer, at=received_at)  # at= from 5.0.0
\`\`\`

### Demo

Run \`python examples/reputation_demo.py\` for the full path: receipts, then ledger, signed snapshot, policy check, threshold proof and dispute. The formats and the scoring formula are open.
`,
      },
      {
        id: 'pacing-profile-overview',
        title: 'The Pacing Profile',
        summary:
          'Prove you kept to an agreed pace of AI development, to someone who can\'t see inside.',
        body: `
This guide helps you prove you kept a promise about how fast you build autonomous systems. Use it when you've agreed a pace with someone else (a regulator, a partner, a rival) and they can't see inside your systems to check.

Think of a speed limit with a sealed tachograph in the truck. The inspector doesn't ride along, but the record shows how fast you went.

The Pacing Profile (\`vouch.profiles.pacing\` in Python, and in every language since 5.0.0) is a set of checks for that. Every record is a Vouch Protocol credential with an \`eddsa-jcs-2022\` proof, so it verifies the same way as any other credential.

## What each module answers

- \`census\` and \`restraint\`: did anyone go over a compute ceiling? This is proved over a list of enrolled devices, and anyone can check the list is complete. In sampled mode, see the note below the list.
- \`recursion\`: how many autonomous steps sit between an artifact and the nearest human decision?
- \`prereg\`: what was a step meant to do, and how will it be judged? Both are fixed before it runs.
- \`custody\`: does the operator's compute account agree with the provider's?
- \`pace\`: a rate, signed by a group, that slows every outstanding grant without revoking any.
- \`fuse\`: a waiting time that grows with the size of a capability step, and can't be shortened by adding more compute in parallel.
- \`redline\`: were the safety thresholds fixed before the results were known? Proven against a log the verifier trusts.
- \`oversight\`: a committed ratio between compute and attested oversight work.
- \`load_auth\`: an authorization bound to the exact weights, re-checked while they stay loaded.
- \`dissent\`: a sealed, dated registration of a concern, released on a declared condition.
- \`disclosure\`: rivals commit first and reveal together, so nobody goes first.

**Sampled mode, in \`census\` and \`restraint\`:**

1. The sample is drawn from a one-time random seed. The verifier commits to the seed in its log before the period starts.
2. It reveals the seed, through a reveal entry in the same log, only once the period is complete below the head that closes it.
3. Records logged after the reveal don't count. So the operator couldn't know the seed while it chose its workloads and records.

By default the sample opens every workload.

## Order needs a trusted log

Several checks turn on which of two records came first:

- a red line policy before the measurement it governs
- a disclosure commitment before its round closes
- a pre-registration before its challenge window

A signer can write any number into its own record, so a log position it writes itself shows nothing. These checks need a log the verifier trusts. Think of a post office date stamp: it counts because the post office applied it, not the sender.

### Naming the trusted log

The verifier names the log by its two public keys and its log identifier, and holds a current Signed Tree Head of its own (\`TrustedLog(public_key=..., mldsa_public_key=..., log_id=..., head=...)\`). A Signed Tree Head is the log's signed summary of everything in it so far.

- **The identifier is required.** One key can sign heads for several logs, and a position in one log says nothing about order in another. So \`sign_tree_head(log_signer, log, log_id=...)\` needs it too.
- **The head is required.** Without it, a check refuses with \`trusted_head_missing\`. A head of size 0 pins nothing, so a check against it refuses with \`trusted_head_empty\`.

### Evidence for each record

Each record comes with evidence, always for the exact bytes that were logged:

- its index in the log
- a Signed Tree Head from that log
- an inclusion proof (\`log_evidence(log, index, tree_head)\`)

Every evidence head must be consistent with the verifier's head and no larger than it, and every proven index must sit below it. So a log that forked its history, before or after the verifier's head, can't place one record in each branch. Pass \`trusted_head=\` to \`log_evidence\` to attach the consistency proof.

### Where a record sits

A record's place in the log comes from its signed form, never from the credential \`id\` its signer chose.

- Its position key (\`position_key(record)\`, also \`evidence_key\`) is the SHA-256 of its canonical JSON with its proof kept, after removing a proof \`@context\` that equals the document's.
- A proof may carry that \`@context\` or leave it out without changing what was signed. So those two forms share one place.
- An unsigned draft of the record, or the same content signed again, has a place of its own. Logging a draft early never gives the signed record an earlier place.
- Anyone can append a record again, so it can sit at several indexes. It counts at the first of them: an evidence map may hold a list of evidence for one record, and the lowest proven index wins.
- \`scan_evidence(log, entries, tree_head)\` builds the map from the verifier's own read of the log, keyed by position, and keeps each record's first index.
- Every form that gives a record its place also counts as that record. The checks that count policies, commitments and device records read a proof \`@context\` equal to the document's as absent before they verify (\`signed_form\`).
- Which records are the same record is decided by content: the record without its proof (\`content_key\`).

The check then compares the proven indexes, and the result's \`ordering\` is \`"proven"\`. A pacing record shown with a proof \`@context\` is refused, since Vouch Protocol never writes one there.

### Checks that read the whole log

A check that must see every entry in a range takes the verifier's own scan of the log instead: \`log_entries\`, every entry from index 0 up to the verifier's head. It must hash to that head's root (\`log_scan_mismatch\` otherwise, \`log_scan_not_supplied\` without it). \`read_log(trusted, entries)\` builds that \`LogScan\`. The red line check and sampled restraint read it.

The verifier must hold every entry in full. An entry held only by its digest, or a JSON object logged as text that isn't canonical, could be any record. So the scan marks it as opaque, and a check that needs that part of the log refuses with \`log_scan_incomplete\`.

### Without a trusted log

Without a trusted log, an ordering check refuses with \`ordering_not_proven\`. A verifier who accepts the signers' own numbers passes \`allow_asserted_ordering=True\`, and the result's \`ordering\` is \`asserted\`.

## Example: commit red lines before the results

\`\`\`python
from vouch import Signer, generate_identity
from vouch.accountability.transparency import TransparencyLog, sign_tree_head
from vouch.profiles.pacing import (
    Threshold, commit_policy, publish_policy, open_threshold, verify_open,
    measurement_record, check_ordering, TrustedLog,
)

def principal(domain):
    kp = generate_identity(domain=domain)
    return kp, Signer.from_keypair(kp)

operator_kp, operator = principal("operator.example.com")
evaluator_kp, evaluator = principal("evaluator.example.org")
log_kp, log_signer = principal("log.example.net")   # the append-only log the verifier trusts
LOG_ID = "https://log.example.net/pacing"           # the name every tree head of that log carries
log, entries = TransparencyLog(), []                # the log, and the records it holds in order

def append(record):
    entries.append(record)
    return log.append(record)

policy = commit_policy([
    Threshold("cyber", "cyber-uplift", ">=", 0.40, "halt"),
    Threshold("autonomy", "autonomy-days", ">=", 30.0, "narrow"),
])
published = publish_policy(operator, policy)
append(published)                                   # the operator logs the commitment first

result = measurement_record(
    evaluator, measurement="cyber-uplift", value=0.52, subject_of_measurement="model-x",
)
append(result)                                      # the evaluator logs the result later

head = sign_tree_head(log_signer, log, log_id=LOG_ID)   # the log signs its current state
trusted = TrustedLog(
    public_key=log_kp.public_key_jwk,
    mldsa_public_key=log_signer.public_key_mldsa_multikey(),  # a tree head carries two signatures
    log_id=LOG_ID,
    head=head,
)

reveal = open_threshold(policy, "cyber")
print(verify_open(reveal, published, operator_kp.public_key_jwk))   # [] means it verifies
reasons = check_ordering(
    published, result, operator_kp.public_key_jwk, evaluator_kp.public_key_jwk,
    log=trusted,
    log_entries=entries,                            # the verifier's own read of the log, checked against the head
    operator_did=operator.get_did(),                # the operator the verifier expects
)
print(reasons, reasons.ordering)                    # [] proven
\`\`\`

It prints \`[]\` and then \`[] proven\`. Both checks passed, and the second one reports its ordering as \`proven\`. The verify functions return the reasons a check fails, so an empty list means all good.

## Inputs the verifier supplies

### The restraint check

\`verify_restraint(..., policy=RestraintPolicy(...))\` takes a policy. The policy states:

- the disclosure modes
- the smallest sample, as a count (\`min_sample_size\`) and as a share of the workloads (\`min_sample_fraction\`, every workload by default)
- the largest ceiling and quota (\`max_ceiling\`, \`max_quota\`)
- the proof backends the verifier trusts (\`allowed_backends\`)

A sampled attestation is refused without a verifier seed, unless the policy sets \`allow_operator_seed=True\`.

The seed is one-time and random. Each period, the verifier:

1. Makes a fresh seed with \`new_sample_seed()\` (32 random bytes). A seed that isn't unpadded base64url of at least 32 bytes is refused.
2. Appends \`seed_commitment(seed, period=...)\` to its trusted log before the period's first record.
3. Fixes the head that closes the period.
4. Checks that every census device has its record or absence below that head.
5. Only then reveals the seed, by appending \`seed_reveal(seed, period=...)\` to the same log.

The operator samples from \`sample_seed_for(seed, period=..., period_root=...)\`.

Pass \`sample_seed=\`, \`log=\`, \`log_entries=\` (the verifier's own read of the log, every entry held in full) and \`device_public_keys=\`. Then:

- The period's records are read from that scan.
- A second, different record for one device is refused.
- The commitment must sit below the period's first record, and must not repeat a seed committed for an earlier period.
- Every record and absence must sit below the reveal entry (\`record_after_seed_reveal\`, or \`sample_seed_reveal_not_logged\` without one).
- An entry the scan holds only by its digest refuses with \`log_scan_incomplete\`.
- Without the scan, the attestation is refused with \`sample_seed_not_bound\`. A seed fixed in the policy is refused with \`sample_seed_static\`.
- An external proof is refused until \`allowed_backends\` names its backend.
- The period total is always opened against the quota.
- Each amount is a whole number below 2^53.

### The ordering check

\`check_ordering(..., log=..., log_entries=[...])\` reads the verifier's own scan of the log, every entry from index 0 up to its head, which must hash to that head's root (\`log_scan_mismatch\`, or \`log_scan_not_supplied\` without it).

- A policy signed with any of the operator's keys between the shown policy and the measurement, under whatever DID, refuses with \`policy_superseded_before_measurement\`. So does one logged with a proof \`@context\`.
- An unsigned draft logged early never moves a policy earlier, because records are placed by their signed form.
- An entry before the measurement that the verifier holds only by its digest, or as JSON text that isn't canonical, refuses with \`log_scan_incomplete\`.
- Pass every key valid for the operator's DID over the period as \`operator_public_keys=\`. Pass \`operator_did=\` to require the shown policy to be issued under the DID you expect.

### Disclosure rounds

\`collect_round(...)\` reads each commitment. A commitment covers the participant's DID and the descriptor digest.

- A participant with several commitments is disqualified (\`duplicate_commitment\`).
- A copied commitment opens only for the participant whose DID it covers. So the copy is ignored (\`copied_commitment\`), and the participant that opens it keeps its place.
- \`evidence\` is keyed by \`evidence_key\`, the record's signed form. So an unsigned draft logged before the close never places a commitment in the round, and two forms of one signed commitment count as one commitment.
- Pass every commitment read from the log. One that's left out can't disqualify anyone.

### Restarts, threads and shared places

**Keep state over a restart.** These objects live in memory. Save their state and pass it back when your service starts again:

- \`AdmissionController\`: save \`tally\` and \`admitted\`, so the custody total carries on.
- \`NonceLedger\`: save \`remaining\` and \`consumed\`, so a spent receipt stays spent.
- \`LivenessChain\`: save \`commitment\` and \`last_seen\`. A new chain has had no sign of life yet, so it cannot lapse. To count the author's silence from the registration, start it with \`LivenessChain(last_seen=registered_at)\`.

Saved state of the wrong shape, or totals that do not add up, are refused with a \`PacingError\`.

**Threads may share one \`AdmissionController\` or one \`NonceLedger\`.** Every admission is counted. \`authorize_step\` checks the ratio and the class floors and spends the receipts in one go. If another step spent part of the same receipts in between, a step that the rest no longer covers is refused, and nothing is spent.

**The pace in force is the same in any order.** When several pace records carry one epoch number, \`select_epoch\` takes the faster rate for each class. Run \`verify_epoch\` on every record first. Pass the record it gave you last time as \`last_accepted\`, and it stays in force until a higher number replaces it.

**A grant counts from its start.** \`effective_standing\` is 0.0 before \`anchored_at\`. \`check_load\` refuses a load before \`anchoredAt\` with the reason \`not_yet_anchored\`.

**A sign of life is dated by your own clock.** Give \`pulse\` the time your service got it. A time with no timezone, or one more than two minutes ahead of your clock, is refused with a \`PacingError\`, and the chain stays as it was.

**Equal values share a place.** When several participants share the highest value, \`evaluate_predicate\` gives \`None\` as the result and names them all in \`tied\`.

\`human_distance\` measures a chain of artifacts of any length.

### Others
- \`chain_census(..., period=...)\` names the period the new census is for, so every decommission must name it.
- \`reconcile(..., mandate=..., mandate_public_key=...)\` checks the mandate that ties together the operator's ledger and the provider receipts.
- \`authorize_step(..., ledger=...)\` takes the same ledger \`accumulate\` used and debits it, so one receipt can't back two steps.
- \`concern_object(..., max_gap_seconds=...)\` sets how long the author's "still alive" chain may go quiet before the concern is released.
- The fuse increment is the operator's own figure, unless the verifier passes the one it expects. Author classes, custody classes and oversight work classes are the signer's own labels.

## Where to read more

See [the Pacing Profile design document](https://github.com/vouch-protocol/vouch/blob/main/docs/pacing-profile.md) and PAD-125 to PAD-135 in \`docs/disclosures/\`. For laws and audits, see the [compliance page](/compliance/). For vehicles, see the [autonomous vehicles guides](https://github.com/vouch-protocol/vouch/blob/main/docs/guides/autonomous-vehicles/README.md).
`,
      },
    ],
  },
  {
    id: 'tools',
    title: 'Tools and community',
    aliases: ['cli', 'ai-assistants', 'conformance', 'community'],
    description:
      'The vouch command and AI assistants that already know Vouch Protocol. A test for your own implementation, the Agent Trust Index, and the Verified Contributor badge.',
    articles: [
      {
        id: 'cli-reference',
        title: 'The vouch command',
        summary:
          'Every vouch command, what it does, and an example you can copy.',
        body: `
This guide lists every \`vouch\` command and its flags. Use it when you know what you want to do and need the exact command.

The \`vouch\` command comes with the \`vouch-protocol\` Python package. It's grouped into five areas: identity, git, media, scan, and attribution. A global \`-v\` / \`--verbose\` flag works on any command.

## Identity and tokens

### vouch init

Make a new agent identity: a DID, an Ed25519 key, and an ML-DSA-44 key for post-quantum signing. It saves the identity to your local keystore, with its lock kept in your computer's vault. With no vault, it asks for a passphrase.

- **With no \`--domain\`**, the identity is a \`did:key\`. It needs nothing hosted. The DID holds one of its two public keys, and \`vouch whoami --mldsa-key\` prints the second. Anyone who has both can check what it signs, offline.
- **With \`--domain\`**, the identity is \`did:web:<domain>\`. Verifiers read its key from the DID Document at \`https://<domain>/.well-known/did.json\`, so it works once you host that file (\`vouch did-document\` prints it).

Run it again and it keeps the identity it saved, adding the post-quantum key if it has none. \`--add-post-quantum-key\` does only that, and makes nothing new. Pair it with \`--did <DID>\` to name the identity.

\`\`\`bash
vouch init -y                              # a did:key, nothing to host
vouch init -y --domain agent.example.com   # did:web:agent.example.com
\`\`\`

- \`--domain <D>\` make a did:web identity for this domain instead of a did:key
- \`--env\` print the saved identity's DID and key as \`export VOUCH_DID=...\` and \`export VOUCH_KEY=...\`, for a client that cannot read the keystore. With no saved identity, it makes and saves one first, so the DID and the key always belong together
- \`--yes\` / \`-y\` save without asking for a passphrase
- \`--add-post-quantum-key --slh-dsa\` also add an SLH-DSA key (\`#key-3\`), for a third proof

To keep a second identity apart from the first, give it a domain, or give it its own folder: \`VOUCH_DIR=~/.vouch-second vouch init\`.

### vouch whoami

Print the DID of your saved identity on one line, so a script can pass it on: \`vouch delegate --to "$(vouch whoami)" ...\` on the other machine.

It prints the identity \`vouch sign\` uses: the one \`VOUCH_DID\` names, or the only one in the keystore.

### vouch unsigned

What a signed call does on this computer when it can't be signed: refuse it (the default) or run it unsigned.

\`\`\`bash
vouch unsigned          # prints refuse or run, and where the choice is kept
vouch unsigned run      # prints the line that turns it on, to run with sudo
vouch unsigned refuse   # prints the line that turns it off again
\`\`\`

Only your computer's admin account can turn it on: \`vouch unsigned run\` prints the one line to run with \`sudo\`. No code argument and no environment variable turns it on. A call under a grant, or one refused for its own arguments, is refused either way. This applies to the Python helpers; the TypeScript helpers always refuse. See [When a call can't be signed](/help/#when-a-call-cant-be-signed).

### vouch did-document

Print the DID Document to host for your did:web identity, at the address \`vouch init --domain\` names. It lists the Ed25519 key that signs.

- \`--out <FILE>\` write it to a file instead of printing it
- \`--did <DID>\` the saved identity, when you have more than one
- \`--post-quantum, --no-post-quantum\` list the post-quantum key (the default) or leave it out. Verifiers require a post-quantum proof on everything a listed key's DID signs, so use \`--no-post-quantum\` only for a DID that signs with Ed25519 alone.

A did:key needs no DID Document, so for one this says there is nothing to host.

### vouch sign "<message>"

Sign a message or action and print a credential.

- With no key flags, it loads your saved identity. It asks for the passphrase if the identity is locked, or reads \`VOUCH_KEY_PASSPHRASE\`.
- \`VOUCH_KEY\` (with \`VOUCH_DID\`) names a different key to sign with.
- With several saved identities, name one with \`--did\` or \`VOUCH_DID\`.

To sign an action, pass \`--json\` with an \`action\`, a \`target\` and a \`resource\`. For example: \`vouch sign --json '{"action":"read","target":"calendar","resource":"calendar/alice"}'\`.

- \`<message>\` the message to sign (positional)
- \`--json\` parse the message as a JSON payload instead of wrapping it as a string
- \`--key <WHERE>\` where the key is, in the \`VOUCH_KEY\` forms: a key file path or \`ephemeral\`. A key typed on the command line is refused, because it would stay in your shell history; put it in \`VOUCH_KEY\` instead
- \`--did <DID>\` agent DID
- \`--header\` prefix the output with \`Vouch-Credential: \`
- \`--valid-for <DURATION>\` how long the credential stays valid, such as 30s, 10m or 2h (default 5m)
- \`--parent <FILE>\` sign under a grant, or a grant chain file (a JSON list, root first). See \`vouch delegate\`. With \`VOUCH_GRANT=grant.json\` set, that grant is used on its own
- \`--no-parent\` sign without the grant that \`VOUCH_GRANT\` names

A message that isn't an action name, such as \`vouch sign "approve order 42"\`, is signed as the action \`sign_message\`, with the text as its resource. A note says so.

\`vouch --version\` prints the installed version.

### vouch verify <token>

Check a credential, given as a file such as \`credential.json\` or as JSON.

The signature is always checked, against one of these:

1. \`--key\`, when you pass one.
2. Otherwise, the key the issuer's DID carries (a did:key) or publishes (a did:web).
3. Or a matching identity in your own keystore. When the CLI uses a key from your keystore for a did:web DID, the output says so. Other machines read that key from the DID Document.

A credential whose signature can't be checked is reported invalid. The message names the DID and what to do: host its DID Document (\`vouch did-document\`), use a did:key, or pass \`--key\`.

A did:key is accepted when it's one of your own saved identities. For anyone else's did:key, pass \`--key\` or \`--trust <DID>\`, since anyone can make a did:key in a moment.

A credential that carries a delegation chain also needs to know where the chain may start. Pass \`--trust\`, list the roots in \`trust.roots\` of a policy file, or save the starting point once with \`vouch trust\`. Without one the check is refused, and the message names the chain's root.

- \`<token>\` the credential, the grant or the grant chain to verify: a file or JSON (positional)
- \`--key <JWK>\` public key as a Multikey or JWK JSON
- \`--trust <DID or domain>\` a trusted starting point for a delegation chain (repeatable)
- \`--policy <FILE>\` read \`trust.roots\` from this policy file. Without \`--trust\`, the roots come from \`--policy\`, \`VOUCH_POLICY\`, \`./vouch-policy.json\`, or else \`$VOUCH_DIR/policy.json\` (\`vouch trust\` writes to the same one)
- \`--did-log <FILE>\` a did:webvh log file to read instead of fetching it (repeatable)
- \`--json\` output as JSON

### vouch delegate

Give another agent's DID part of what you may do. The grant is a signed credential. It names a delegate, an action (or a comma-separated list), a resource and, if you like, a target. The command prints when it ends.

With \`--parent <FILE>\` (a grant you hold, or the grant chain you were handed), it passes on a narrower part. The output is the grant chain to hand the delegate. A grant that's broader than its parent is refused.

- \`--to <DID>\` the delegate's DID (\`vouch whoami\` on their machine prints it)
- \`--action <A>\`, \`--target <T>\`, \`--resource <R>\` what the grant covers. The resource is a plain prefix, not a pattern: \`--resource reports\` covers \`reports\` and anything under it, such as \`reports/q3\`, but not \`reportsX\`
- \`--parent <FILE>\` pass on part of a grant you hold. With \`VOUCH_GRANT=grant.json\` set, that grant is used on its own
- \`--no-parent\` make a grant of your own, even when \`VOUCH_GRANT\` is set
- \`--valid-for <DURATION>\` how long the grant stays valid, such as 30m or 8h. In code a grant lasts 5 minutes unless you give \`valid_seconds\`; \`vouch delegate\` gives 1 hour unless you give \`--valid-for\`.
- \`--status-list <URL>\` give the grant a place in a list on your website, so \`vouch revoke grant.json\` can take it back on every server
- \`--out <FILE>\` write to a file instead of printing
- \`--did <DID>\` your DID, when you have more than one saved identity

### vouch trust and vouch untrust

- \`vouch trust <DID>\` saves a starting point for delegation chains. A bare domain such as \`example.org\` means \`did:web:example.org\`.
- \`vouch trust\` alone lists them.
- \`vouch untrust <DID>\` removes one, everywhere the file names it.
- \`--policy <FILE>\` names the policy file to change. Without it, they change the one in use: \`VOUCH_POLICY\`, then \`./vouch-policy.json\`, then \`$VOUCH_DIR/policy.json\` (\`~/.vouch/policy.json\` by default)
- \`--yes\` goes ahead when the change also decides who else may call

They're saved as \`trust.roots\`, and the rest of the file stays as it was, comments included. Library verifiers read only what they're given.

### vouch connect

Let Codex, Claude Code or another AI assistant use a protected MCP server (such as one for your files or GitHub). It signs each call on the way. See [Connect Codex or Claude Code to a protected server](#connect-an-assistant).

- \`vouch connect <ADDRESS>\` connects, shows what each tool's calls are signed for, saves it, and prints the line that adds it to your AI assistant. Put \`VOUCH_GRANT=grant.json\` in front to sign under a grant
- \`vouch connect -- <PROGRAM>\` does the same for a server that is a program
- \`vouch connect <NAME>\` is what your AI assistant starts. In a terminal, it looks at the server again and shows what changed
- \`vouch connect\` alone lists the saved ones
- \`--target <NAME>\` names the server, when your grant doesn't
- \`--resource <TOOL=TEMPLATE>\` says what to sign a tool's calls for
- \`--policy <FILE>\` signs only what your own rules allow too
- \`--cert\`, \`--cert-key\` and \`--ca\` are for a server that asks for your certificate
- \`--name\` chooses the name, and \`--save\` sets it up from a script

### vouch revoke

Stop an agent, or take back a grant. It counts from the next call on. See [Stopping an agent or a grant](#stop-an-agent).

- \`vouch revoke <DID>\` stops that agent at this server
- \`vouch revoke grant.json\` stops one grant, and every grant made from it. On the computer that gave a grant with \`--status-list\`, it takes it back on every server
- \`vouch revoke\` alone lists what is stopped
- \`--undo\` takes one off your server's list again
- \`--refresh\` signs the lists on your website again, for another 30 days
- \`--policy <FILE>\` names the server's policy file. Without it: \`VOUCH_POLICY\`, then \`./vouch-policy.json\`

### vouch policy

The policy file, \`vouch-policy.json\`, is the one file that every guard, the MCP signer, the vitals service, the sidecar and the media server read. See "One policy file for every guard".

- \`vouch policy init --root <DID or domain> [FILE]\` writes a policy for agents that hold a grant from that root (\`vouch-policy.json\` by default)
- \`vouch policy init --signer --action <A> [FILE]\` writes a policy for the machine that signs: what its own identity may sign, for \`vouch sidecar\` and \`vouch mcp-signer\`. It then prints the line that adds the MCP signer to Codex, and the one for Claude Code
- \`--action <A>\` and \`--resource <PATH>\` narrow what they may do. \`--target <T>\` names a web service, and \`--force\` replaces a file that is there
- \`vouch policy check [FILE]\` loads the file and lists every problem with its place in the file. \`--show\` also prints the policy as it was read

### vouch keys convert

Turn an older key into the current key file format, once. The old key is left where it was, so delete it once the new file works. It is also how you back up an identity whose lock is in the OS vault: the key file opens anywhere.

\`\`\`bash
vouch keys convert old-key.jwk --did did:web:agent.example.com --out agent-key.json
vouch keys convert --from-keystore did:web:agent.example.com --out agent-key.json
\`\`\`

- \`FILE\` an older key file: a private Ed25519 JWK or an identity file
- \`--from-keystore <DID>\` the identity \`vouch init\` saved for this DID
- \`--from-keyring <DID>\` an identity an older release kept in the operating system's keyring
- \`--did <DID>\` the DID the key belongs to (needed for a bare JWK)
- \`--out <PATH>\` write the key file here (never overwrites). It holds the key with no lock, so keep it somewhere safe

### vouch sidecar

Run the signing sidecar. It's a small local server that holds your agent's key and signs what the agent is about to do, so the model never has the key.

The sidecar is the Go \`vouch-sidecar\` binary. \`vouch sidecar\` finds the binary and starts it with your flags. When it finds none, it downloads the binary for your platform from the sidecar's GitHub release, and checks it against the release's \`SHA256SUMS\` before running it. You can also use the container image, or point \`VOUCH_SIDECAR_BIN\` at one you have.

It needs a policy file. With no flags, it signs as the identity \`vouch init\` saved, asking for the passphrase if it has one.

- \`--policy <FILE>\` the policy file (or \`VOUCH_POLICY\`, or \`./vouch-policy.json\` in the folder it starts in; it never reads \`~/.vouch/policy.json\` unless named). At start it logs which file it read and how it found it. Its \`rules\` say what the sidecar signs, and its \`signing\` section sets the validity window (\`defaultValidity\`, \`maxValidity\`), the post-quantum proof set (\`hybrid\`) and consent (\`consent\`)
- \`--did <DID>\` which identity to sign as, when the keystore holds more than one
- \`--key <FILE>\` where the key is, in place of the keystore: a key file, \`kms:aws:<key>\`, \`kms:gcp:<key version>\` (an Ed25519 key in AWS KMS or Google Cloud KMS, which cannot be combined with \`signing.hybrid\`), or \`ephemeral\` for a throwaway key for local testing (the same forms as \`VOUCH_KEY\`)
- \`--host <ADDRESS>\` and \`--port <PORT>\` where to listen (default 127.0.0.1:8877). Listening beyond this machine needs \`VOUCH_SIDECAR_TOKEN\`
- \`--otel-endpoint <URL>\` send traces to an OpenTelemetry collector
- \`-s\` or \`--sensitive\` stops the start in this release
- \`--verbose\` log every request

### vouch vitals

Run one heartbeat vitals service as a small web service (needs \`pip install "vouch-protocol[vitals]"\`). Agents send a signed heartbeat at every interval, and get back a short-lived LivePass signed by the vitals service's own key.

The policy file's \`heartbeat.vitalsService\` section sets which agents it accepts, how often they send heartbeats, how long live passes last, and whether heartbeats must name this vitals service.

- \`--policy <FILE>\` the policy file (or \`VOUCH_POLICY\`, or \`./vouch-policy.json\`)
- \`--did <DID>\` picks the vitals service's own identity from the keystore, and \`--key <FILE>\` uses a key file instead. A locked identity opens only with \`VOUCH_KEY_PASSPHRASE\`, because the vitals service never prompts
- \`--create-identity\` make and keep a did:key identity, only when the keystore holds no identity file at all (its lock is kept in the OS vault, or \`VOUCH_KEY_PASSPHRASE\` locks it when set)
- \`--no-passphrase\` with \`--create-identity\`, keep the new key with no lock, for a container with no OS vault (the heartbeat image sets it). \`VOUCH_KEY_PASSPHRASE\` still locks it when set
- \`--dev\` use a throwaway key. Needs \`--did\`, as in \`--dev --did <DID>\`
- \`--host <ADDRESS>\` (default 127.0.0.1, also \`VOUCH_VITALS_HOST\`) and \`--port <PORT>\` (default 8088, also \`VOUCH_VITALS_PORT\`). The vitals service speaks plain HTTP, so put a TLS proxy in front of it for network use
- \`--data-dir <DIR>\` where revocations made with \`POST /revoke\` are saved (default \`~/.vouch/vitals\`, or set \`VOUCH_VITALS_DATA_DIR\`). A restart keeps them, and replicas don't share them. Each vitals service needs its own folder. At start it refuses a folder another running vitals service holds, one other users can change, or one it can't write to. Keep it on a local disk, since the folder lock doesn't hold on a network share. The owner and permission checks run on POSIX systems (Linux, macOS) only
- \`--trusted-authority <DID=KEY>\` an authority whose AuthorityState the vitals service takes (repeat for each), and \`--max-authority-state-seconds\` the longest lifetime of such a state
- \`--session-lineage <off|report|enforce>\` and \`--lapse-requires-reset\` (see Session lineage in the Heartbeat Quickstart)

\`POST /revoke\` works only when \`VOUCH_VITALS_REVOKE_TOKEN\` is set.

### vouch history <did>

Show one agent's history from the records this machine keeps, each one checked (see One agent's history). With no flags, it also reads the audit trail a guard in this folder writes by default (see Audit trails).

\`\`\`bash
vouch history did:key:z6Mk... --audit-trail audit.jsonl --audit-head audit-head.json --audit-head-key z6Mk...
\`\`\`

- \`--audit-trail <FILE>\` an audit trail (JSONL), and \`--audit-head <FILE>\` its signed head; the n-th head goes with the n-th trail
- \`--audit-head-key <KEY>\` the key the heads are checked with, or \`--audit-head-signer <DID>\` a DID you trust to sign heads, its key given with \`--key\`
- \`--flight-recorder <FILE>\`, \`--transparency <FILE>\` (receipts with \`entry\`, \`index\`, \`proof\` and \`sth\`), \`--grants <PATH>\`, \`--vitals-dir <DIR>\` and \`--live-passes <PATH>\` the other sources
- \`--key <DID=KEY>\` the public key (a Multikey or JWK) of a signer you trust. \`--key DID=mldsa:MULTIKEY\` gives a signer's ML-DSA-44 key, so its post-quantum proofs are checked and its records without one fail
- \`--log-key <KEY>\` the transparency log's public key
- \`--json\` print JSON instead of a table

Every source can be given more than once. It exits with 1 when any record failed its check and 2 on bad input.

### vouch media

\`vouch media sign\` and \`vouch media verify\` are described under Media below. \`vouch media serve\` runs the media server (C2PA image and audio signing over HTTP, port 21001):

- \`--host <ADDRESS>\` and \`--port <PORT>\` where to listen (\`VOUCH_MEDIA_HOST\` and \`VOUCH_MEDIA_PORT\`)
- \`--policy <FILE>\` the policy file. Its \`network.allowedOrigins\` (web origins, including \`chrome-extension://\` and \`moz-extension://\` for the browser extension) and \`network.allowedHosts\` say which origins and host names it serves
- \`--trust-anchors <PEM>\` CA certificates trusted for C2PA verification. With c2pa 0.29 and later, a manifest from a CA not in it is invalid, so pass the C2PA trust list
- \`--max-body-bytes <N>\` the largest request body

The server signs with the key \`VOUCH_KEY\` names (\`VOUCH_DID\` picks the DID).

Every request except the health checks sends the bearer token in \`VOUCH_MEDIA_TOKEN\` (or the one the server keeps in \`$VOUCH_DIR/media-token\`). An address other machines can reach needs a \`VOUCH_MEDIA_TOKEN\` of at least 32 characters. The token never goes on the command line.

### vouch mcp-signer

Run the MCP signer server (needs \`pip install "vouch-protocol[mcp-signer]"\`, or \`pip install vouch-mcp-signer\`, which also installs the \`vouch-mcp-signer\` command). It signs only what the policy file's rules allow for its own DID. With \`VOUCH_GRANT=grant.json\` in its environment, it signs nothing that grant doesn't cover.

- \`--policy <PATH>\` the policy file (or \`VOUCH_POLICY\`, or \`~/.vouch/policy.json\`, your own one). It never reads a policy only because it is in the folder it was started in. At start it prints which file it read and how it found it, and names a \`vouch-policy.json\` in its folder that it did not read, with the \`--policy\` line that uses it. The sidecar looks at \`--policy\` and \`VOUCH_POLICY\` too, but then at \`./vouch-policy.json\`. To have both read one file, name it with \`VOUCH_POLICY\`
- \`--aat-chain <PATH>\`, \`--aat-holder-key <PATH>\`, \`--aat-root-key <PATH>\` take the rules from an AAT delegation chain's leaf, with the holder's key and the root key the chain must start at
- \`--allow-caller-time\` let a tool caller's \`now_iso\` stand even when it is far from this server's clock
- \`--traceback\` show the full traceback when the server cannot start

## Git

### vouch git init

Set up git to sign your commits with your Vouch Protocol identity. It:

1. Exports your identity to an SSH signing key.
2. Sets git to sign commits (commit.gpgsign=true, gpg.format=ssh).
3. Uploads the key to GitHub, with the \`gh\` CLI when it's installed. Otherwise it opens GitHub's key page and shows the key to paste.
4. If you like, installs a commit-trailer hook and a README badge.

Commits show Verified on GitHub once the key is uploaded. The hook writes the full did:key of the signing key as the \`Vouch-DID\` trailer. If you set this up with an earlier release, run \`vouch git init\` once more to switch to the did:key trailer.

- \`--no-trailer\` skip the prepare-commit-msg trailer hook
- \`--no-badge\` skip the README badge prompt

### vouch git status

Show the current Vouch Protocol git signing setup: SSH key and fingerprint, the relevant git config, and whether the commit hook is installed.

### vouch git verify [commit]

Checks two things for each commit: that its signature verifies (git decides), and that its Vouch-DID trailer is exactly the did:key of the key that signed it.

An older short did:vouch: trailer is reported as legacy (not tied to the key), never as verified. Commits without a trailer are skipped. With no argument, it checks recent commits.

- \`[commit]\` a specific commit hash (optional positional)
- \`-n\`, \`--count <N>\` number of recent commits to verify (default: 10)
- \`--strict\` exit non-zero if any commit fails

## Media

### vouch media sign <image>

Sign an image. By default it uses native Vouch Protocol signing (no certificates), and writes a _signed copy plus a sidecar file.

- \`<image>\` path to the image (positional)
- \`-o, --output <path>\`, \`-n, --name <name>\`, \`-e, --email <email>\`, \`--did <DID>\`, \`--key <JWK>\`, \`--title <title>\`
- \`--pro\` set the credential's type label to \`PRO\` (it is \`FREE\` otherwise); the label is a plain marker and changes nothing else
- \`--c2pa\` use the C2PA industry standard instead of native signing
- \`--no-post-quantum\` sign with the Ed25519 key alone; the default is both keys

### vouch media verify <image>

Check an image's signature. \`--json\` for JSON, \`--c2pa\` to check a C2PA manifest instead.

- A native signature is checked against the key of the DID it names.
- A native record needs both signatures. A \`did:key\` names the Ed25519 key alone, so give the signer's other key with \`--mldsa-key DID=KEY\`. The signer prints it with \`vouch whoami --mldsa-key\`. For a record made with an older version, add \`--no-require-post-quantum\`.
- A C2PA manifest counts as valid only when its own validation state is Valid or Trusted, with no failures.

Native records signed in the older formats 3.1 and 3.0 still verify, with a warning. Their fingerprint covers the pixels (and, in 3.1, a listed set of display settings), not the whole file. So an old sidecar also verifies a copy whose other display settings were edited. In Python, \`verify_image_native(path, min_version="3.2")\` accepts only records that cover the whole file, and fails older ones with a reason.

## Scan

### vouch scan [path]

Look through a file or folder for Vouch Protocol private keys left lying around (the open-source detection stage of PAD-058). A missing path exits with status 2.

It finds the keys Vouch Protocol writes:

- a private JWK, with its members in any order
- a saved identity, and a key file
- a private Multikey on its own (\`z3u2...\`)
- the signing key \`vouch git init\` makes
- post-quantum keys
- a seed in a setting
- recovery shares: one share is listed at high severity, and enough shares of one backup in one file to rebuild the keys are critical

It looks inside folders whose names start with a dot, such as \`.github\`, \`.vscode\` and \`.cursor\`. Build output, installed packages and the caches of tools stay out, such as \`.git\`, \`node_modules\`, \`.venv\`, \`build\`, \`dist\`, \`target\` and \`.cache\`. So do lock files and files of a binary format, such as pictures.

The report is safe to share. Each finding names the kind of key, the file, the line and a short hash, and shows the key itself as \`[hidden]\`. A key in a file's name is hidden too, in any spelling. A seed in a setting, a recovery phrase and a key that looks typed get no hash, because a person may have made them up from something easy to guess.

It reads files of any size. When a file or folder could not be read, the command names it on the error stream and exits with status 3, so a build stops there too. So a clean answer means every file it looks at was read. A link to a folder outside the scan is not followed: the command names it and the folder it leads to. To check that folder, run \`vouch scan\` on it.

- \`[path]\` file or directory (default: current directory)
- \`--json\` findings as JSON
- \`--exit-nonzero-on <critical|high|medium|low>\` exit with status 1 at or above this severity (default: critical)

## Fenced runs

### vouch run [options] -- <command>

Start a command inside a fence the Linux kernel enforces (Landlock, Linux 5.13 or newer). Think of a fenced yard: the command can move around inside, but can't reach past it.

- It can open files in its workspace, the system runtime folders, and the paths you add.
- Local services stay closed.
- The network stays open.
- The Vouch Protocol key store always stays outside.

Exit code 125 means the policy was refused, or the fence can't be enforced on this machine.

- \`--workspace <DIR>\` folder the agent works in (default: current folder)
- \`--ro <PATH>\`, \`--rx <PATH>\`, \`--rw <PATH>\` extra path to read, read and execute, or read and change
- \`--protect <PATH>\` extra path that must stay outside the fence
- \`--drop-env <NAME>\` extra environment variable to remove
- \`--no-system-paths\` leave the system runtime folders out
- \`--report <FILE>\` write a JSON record of the fence that was applied
- \`--plan\` print the fence and exit
- \`--allow-unfenced\` run anyway on a machine that cannot enforce the fence; the report says \`"fenced": false\`
- \`--allow-local-services\` let the agent reach local services over Unix sockets and keep \`SSH_AUTH_SOCK\`, \`DBUS_SESSION_BUS_ADDRESS\` and \`GPG_AGENT_INFO\`
- \`--grant <FILE>\` have the kernel enforce a signed grant's \`kernelScope\` (needs \`--grant-issuer\`)
- \`--grant-issuer <DID>\` the DID that must have issued the root grant; \`--grant-any-issuer\` accepts any issuer
- \`--audit <FILE>\` write each kernel allow and deny decision as a JSON line
- \`--breaker-start <LABELS>\` with a labeled grant, what the agent's input and output already carry: a comma list of \`private_data\`, \`untrusted_input\` and \`exfiltration\`, or \`none\`
- \`--kernel-optional\`, \`--allow-privileged-agent\`, \`--grant-offline\` run with a grant even where the kernel cannot enforce all of it, as root, or without a revocation check; the report says so

## Attribution

\`vouch attribute\` records which parts of your code a human wrote and which an AI wrote, and produces a signed manifest (PAD-061). Its subcommands are \`record\`, \`hook\`, \`finalize\`, \`blame\` and \`verify\`. Most accept \`--session <id>\`.

- \`vouch attribute record <path>\` record a single AI edit
- \`vouch attribute hook\` read a Claude Code PostToolUse event from stdin and record the edit
- \`vouch attribute finalize\` sign the manifest for the session
- \`vouch attribute blame <path>\` show per-line authorship (AI / human / prior)
- \`vouch attribute verify\` verify a manifest's signatures and region completeness. \`--ai-key did:key:...\` pins the AI session key you expect, and \`--check-files\` checks the files on disk too

## Helper binaries

These are separate programs you run directly (not as vouch subcommands):

- \`vouch-mcp-signer\` Model Context Protocol server, exposes Vouch Protocol signing and verification to MCP-aware agents (the same as \`vouch mcp-signer\`)
- \`vouch-sidecar\` the Go Identity Sidecar, the one sidecar. Download it from a \`sidecar-v*\` release on GitHub, run the container image, or build it from source with \`go-sidecar/build-native.sh\`. The SDK clients talk to it on port 8877
`,
      },
      {
        id: 'vscode-extension',
        title: 'The VS Code extension',
        summary:
          'Add a sign and verify starter, make a did:web identity and open the AI assistant from inside your editor.',
        body: `
This is for you if you write agents in VS Code.

## What it does

- **Insert a starter.** Open the command palette (Ctrl or Cmd, Shift, P) and run **Vouch: Insert local-first quickstart at cursor**. Pick Python, TypeScript or Go.
- **Make an identity for your domain.** Run **Vouch: Generate a did:web identity**. It asks for the domain and runs \`vouch init --domain\` in a terminal. This needs \`pip install vouch-protocol\`.
- **Ask a question.** Run **Vouch: Ask the AI Assistant**. It opens the [Vouch Protocol AI Assistant](/ask/) in your browser.
- **Type a short word.** \`vouch-quickstart\`, \`vouch-hybrid-pq\` and \`vouch-middleware\` fill in code as you type.

## Get it

The extension and its setup steps are in the [vscode-vouch folder](https://github.com/vouch-protocol/vouch/tree/main/vscode-vouch) on GitHub. It needs VS Code 1.85 or newer.
`,
      },
      {
        id: 'http-api-clients',
        title: 'HTTP API clients',
        summary:
          'Sign, verify and handle audio over HTTP, with ready-made TypeScript and Python clients.',
        body: `
Most people use an SDK, which signs inside your own program. Sometimes you would rather send a request to a server you run. These clients do that.

## Start the server

\`\`\`bash
pip install "vouch-protocol[media-server]"
vouch media serve
\`\`\`

It listens on \`http://127.0.0.1:21001\`. Every call except the health checks sends \`Authorization: Bearer <token>\`. The token is \`VOUCH_MEDIA_TOKEN\`, or the one the server keeps in \`~/.vouch/media-token\`.

## What it answers

| Call | What it does |
|---|---|
| \`GET /health\` | Says the server is up |
| \`POST /sign\` and \`POST /verify\` | Sign and check an image |
| \`GET /audio/health\` | Says the audio part is up |
| \`POST /audio/sign\`, \`/audio/embed\`, \`/audio/detect\` | Sign audio, add a watermark, find a watermark |

## The clients

[sdks/clients](https://github.com/vouch-protocol/vouch/tree/main/sdks/clients) holds a TypeScript client, a Python client and the OpenAPI file they are made from. Copy them from the repo. For another language, run an OpenAPI generator on \`openapi.json\`.

The signing sidecar is a different server, for signing what an agent is about to do. See [Run the sidecar](/help/#sidecar-deployment).
`,
      },
      {
        id: 'assistants',
        title: 'AI assistants',
        summary:
          'Get help with Vouch Protocol from Claude, ChatGPT, Gemini or the chat on this site.',
        body: `
This guide helps you set up an AI assistant that already knows Vouch Protocol. Use it when you'd rather ask questions or get code written than read the docs.

Four AI assistants already know Vouch Protocol. They share one knowledge base, so they give the same answers. Pick the one that lives where you already work:

- **Claude skill**: for Claude Code. It reads your repo, edits files and runs commands, so it suits hands-on integration work.
- **OpenAI custom GPT**: a configuration you paste into ChatGPT's GPT builder.
- **Gemini Gem**: a ready-made Gem for Google Gemini, handy next to Docs, Sheets and Gmail. You can also build your own.
- **The Vouch Protocol AI Assistant**: the chat helper on this website. It signs real credentials as it works, and you can run your own copy.

## Installing the Claude skill {#claude-skill-install}

### Install (recommended): the marketplace

Add the Vouch Protocol marketplace once, then install the plugin:

\`\`\`
/plugin marketplace add vouch-protocol/vouch
/plugin install vouch-protocol@vouch
\`\`\`

Run \`/plugin\` to check it's enabled. The skill loads by itself when you mention Vouch Protocol topics, so there's nothing else to do.

### Install (manual)

Prefer to drop it in by hand? Copy the skill folder into your skills directory.

\`\`\`bash
git clone https://github.com/vouch-protocol/vouch
mkdir -p ~/.claude/skills
cp -r vouch/claude-skill/skills/vouch-protocol ~/.claude/skills/
\`\`\`

\`\`\`powershell
git clone https://github.com/vouch-protocol/vouch
New-Item -ItemType Directory -Force "$env:USERPROFILE\\.claude\\skills"
Copy-Item -Recurse -Force vouch\\claude-skill\\skills\\vouch-protocol "$env:USERPROFILE\\.claude\\skills"
\`\`\`

Restart Claude Code and run \`/skills\`. You should see \`vouch-protocol\` listed.

### Use the same skill in Codex

Codex reads the same skill format. Copy the skill's folder to the place Codex looks in:

\`\`\`bash
git clone https://github.com/vouch-protocol/vouch
mkdir -p ~/.agents/skills
cp -r vouch/claude-skill/skills/vouch-protocol ~/.agents/skills/
\`\`\`

In Codex, start your question with \`$vouch-protocol\` to use it.

### What triggers it

The skill loads when your prompt mentions \`vouch-protocol\`, \`did:web\`, \`eddsa-jcs-2022\`, \`mldsa44-jcs-2024\`, \`BitstringStatusList\`, \`LivePass\`, \`Heartbeat Protocol\`, or natural-language variants like "sign a credential with Vouch" or "verify a Vouch credential."

### What's inside

The plugin lives at \`claude-skill/\`. It holds:

- \`SKILL.md\` (the skill), under \`skills/vouch-protocol/\`
- a \`.claude-plugin/plugin.json\` manifest
- a \`reference/\` folder covering the language SDKs, the credential format, delegation, post-quantum, revocation, state verifiability, integrations, and troubleshooting

### Updating

If you installed from the marketplace:

\`\`\`
/plugin marketplace update vouch
\`\`\`

If you installed by hand, pull the repo and copy the folder again. The skill changes with the protocol, so update it whenever Vouch Protocol ships a new cryptosuite or changes an SDK.

### Customising for your team

Fork the \`claude-skill/\` folder and edit the references to add your DID prefix, your verifier hostname and your team's action names. Update the description in \`SKILL.md\` so it also loads on your team's words.

### What if I use Claude Desktop or the web app

Skills are a Claude Code (CLI) feature. On Desktop or the web app, paste the contents of \`SKILL.md\` and the \`reference/*.md\` files you need into your project's Custom Instructions.

## Let Codex or Claude Code sign what it does {#mcp-signer-install}

To let your AI assistant use a protected MCP server (such as one for your files or GitHub), you need one command, \`vouch connect\`, and nothing from this section. See [Connect Codex or Claude Code to a protected server](#connect-an-assistant). The steps here are for an AI assistant that signs other things, on request.

The skill explains Vouch Protocol. The MCP signer lets the AI assistant sign: it holds a key on your machine, and signs only what you allow.

\`\`\`bash
pip install "vouch-protocol[mcp-signer]"
vouch init -y
vouch policy init --signer --action read
\`\`\`

1. The first line installs it.
2. The second makes an identity for this machine.
3. The third says what it may sign, here \`read\` and nothing else. It then prints one line for Codex and one for Claude Code. Copy the one you need.

For Codex the line looks like this:

\`\`\`bash
codex mcp add vouch -- /full/path/to/vouch mcp-signer --policy /full/path/to/vouch-policy.json
\`\`\`

Codex now has a \`sign\` tool. If somebody gave this agent a grant, put \`VOUCH_GRANT=grant.json\` in front of the third command, and the line it prints includes the grant. Every signature is then made under that grant, and the AI assistant can't step outside it.

## Building the OpenAI custom GPT {#openai-gpt-build}

Build your own custom GPT from the configuration in \`openai-gpt/\` in the repo. It takes a few minutes.

### Build steps

1. Open https://chatgpt.com/gpts/editor and click Create.
2. Switch to the Configure tab.
3. Paste each field from its file:
   - **Name** ← \`name.txt\`
   - **Description** ← \`description.txt\`
   - **Instructions** ← \`instructions.md\` (the whole file)
   - **Conversation starters** ← one line per starter from \`conversation-starters.md\`
4. Upload all files in \`openai-gpt/knowledge/\` to the Knowledge section.
5. Enable Web Browsing and Code Interpreter. Leave DALL-E off.
6. Optionally add Actions: paste \`actions.yaml\`, configure auth per \`actions-auth.md\`. This lets the GPT call the hosted Vouch Protocol AI Assistant to sign for you.
7. Save as "Only me" first. Test in the preview pane. Promote to "Anyone with the link" or "Public" when you are satisfied.

### Why we publish the config instead of a shared GPT

A custom GPT belongs to one OpenAI account, and it can't be forked. With the source in the repo, your team builds a copy it owns, can check, and can update.

Want a ready-made GPT? [Ask for one](https://github.com/vouch-protocol/vouch/discussions/new?category=ideas&title=Shared%20Vouch%20Protocol%20GPT&body=I%20would%20like%20a%20ready-made%20Vouch%20Protocol%20GPT%20that%20I%20can%20open%20in%20ChatGPT.%0A%0AWhat%20I%20want%20to%20use%20it%20for%3A%20).

### Updating

When Vouch Protocol changes an SDK or ships a new cryptosuite, pull the latest \`openai-gpt/\` from the repo. In the GPT editor, replace the knowledge files (the builder matches them by filename), and bump the version note in the Instructions.

## Creating the Gemini Gem {#gemini-gem-create}

### Open the shared Gem

Open the [Vouch Protocol Helper in Gemini](https://gemini.google.com/gem/1uzc1aCAhxcRN9TCjPnQbw8WYPGPO4XSI?usp=sharing) and ask your question. There's nothing to build.

### Build your own

1. Open https://gemini.google.com/gems/create.
2. Click New Gem.
3. Paste \`gemini-gem/name.txt\`, \`description.txt\`, and \`instructions.md\`.
4. Upload \`gemini-gem/knowledge/vouch-knowledge.md\`. It is one file with a section for every topic.
5. Add the prompts from \`examples.md\` as the Gem's Examples.
6. Click Preview and run a test prompt.
7. Save & share (Private / Anyone with the link / Workspace org).

### Workspace integration

Gems live inside Gemini, so they can use Google Workspace tools. The Vouch Protocol Gem is told to:

- Confirm before creating any Doc, Sheet, or email.
- Use Google Search when you ask about current GitHub state.

### Free tier vs Advanced

On the free tier, Gems take less knowledge. If the file is too large, keep the overview, quickstart, credential format and troubleshooting sections. Gemini Advanced and Workspace plans take the full file.

### Sharing inside your Workspace org

In the Gem's Save dialog, choose "Visible to anyone in [your org]". Workspace admins can install Gems for all users from the admin console.

## Gemini CLI and Antigravity CLI {#gemini-cli}

The \`gemini-extension/\` folder installs in both Google terminal agents. It connects them to \`vouch-mcp-signer\`, the Vouch Protocol MCP server. The signing key stays in the server's process, so the model only ever sees signed credentials.

\`\`\`bash
pip install vouch-mcp-signer   # the MCP server
vouch init -y                  # an identity in ~/.vouch
vouch policy init ~/.vouch/policy.json --signer --action send_email   # what it may sign
gemini extensions install https://github.com/vouch-protocol/vouch --path gemini-extension
\`\`\`

For the Antigravity CLI, install the same folder as a plugin: \`agy plugin install <path to gemini-extension>\`, then \`agy plugin enable vouch\`.

It brings an always-on rule and three skills: \`vouch-sign\`, \`vouch-identity\` and \`vouch-session\`. At install, both ask for \`VOUCH_KEY\` and \`VOUCH_KEY_PASSPHRASE\` (kept in the keychain), \`VOUCH_DID\`, \`VOUCH_POLICY\` and \`VOUCH_DIR\`.

## Running the Vouch Protocol AI Assistant yourself {#assistant-local}

The chat helper on vouch-protocol.org is open source, under \`website-agent/\` in the repo. You can run your own copy.

### Three processes, three terminals

#### 1. Dev sidecar (ephemeral Ed25519 key, dev only)

\`\`\`bash
cd ~/vouch-protocol/website-agent/backend
python -m vouch_agent.dev_sidecar --did did:web:agent.example.com --port 8877
\`\`\`

#### 2. Agent backend (FastAPI + RAG + signer client)

\`\`\`bash
cd ~/vouch-protocol/website-agent/backend
cp ../.env.example ../.env
# edit ../.env to add your LLM key
uvicorn vouch_agent.main:app --host 127.0.0.1 --port 8000
\`\`\`

#### 3. Chat widget (standalone Next.js harness)

\`\`\`bash
cd ~/vouch-protocol/website-agent/standalone
npm install
npm run dev    # http://localhost:3200
\`\`\`

Open **http://localhost:3200**. The status strip shows backend OK, sidecar OK, and how many pieces of the knowledge base it has loaded.

### Pick an LLM provider

The backend works with three:

\`\`\`bash
# Anthropic (default)
export VOUCH_LLM_PROVIDER=anthropic
export ANTHROPIC_API_KEY=sk-ant-...

# OpenAI
export VOUCH_LLM_PROVIDER=openai
export OPENAI_API_KEY=sk-...

# Google Gemini
export VOUCH_LLM_PROVIDER=gemini
export GEMINI_API_KEY=...
\`\`\`

\`\`\`powershell
# Anthropic (default)
$env:VOUCH_LLM_PROVIDER = "anthropic"
$env:ANTHROPIC_API_KEY = "sk-ant-..."

# OpenAI
$env:VOUCH_LLM_PROVIDER = "openai"
$env:OPENAI_API_KEY = "sk-..."

# Google Gemini
$env:VOUCH_LLM_PROVIDER = "gemini"
$env:GEMINI_API_KEY = "..."
\`\`\`

Or set them in \`website-agent/.env\`, which the backend reads when it starts.

### The hosted Vouch Protocol AI Assistant's DID, A2A endpoint and agent card

The hosted Vouch Protocol AI Assistant uses the DID \`did:web:agent.vouch-protocol.com\`. It resolves to \`https://agent.vouch-protocol.com/.well-known/did.json\`, which it serves itself from its sidecar's key. Check a credential it signed with \`vouch.verify(credential)\`.

Other agents can reach it over A2A (agent-to-agent messages):

- \`POST /a2a\` takes a JSON-RPC 2.0 \`message/send\` request with text parts. It answers the same way the chat does, with the same 4000-character limit. The reply's signed Vouch Protocol credential is in \`metadata.vouchCredential\`. It only answers questions here: no actions can be run through it.
- \`GET /.well-known/agent-card.json\` returns the signed A2A agent card. It's signed with \`vouch.integrations.a2a.sign_agent_card\`, is valid for 30 days, and lists \`https://agent.vouch-protocol.com/a2a\` as its URL.

If you run your own, set \`VOUCH_A2A_URL\` to your own A2A endpoint. The DID resolves once your hostname reaches the app over HTTPS, so it needs a DNS record and a TLS certificate.

### Production deployment

For production, swap the dev sidecar for the Go sidecar (\`vouch-sidecar\`) backed by KMS. Run the agent backend behind a reverse proxy with TLS. The backend stands on its own: everything else (LLM provider, sidecar URL, CORS allow-list) is set with environment variables.
`,
      },
      {
        id: 'test-your-implementation',
        title: 'Testing conformance',
        summary:
          'Run the conformance test and see which level your implementation reaches.',
        body: `
This guide helps you check that an implementation follows Vouch Protocol correctly. Use it when you've built or changed one, and want to know it works with everyone else's.

## What conformance checks

There are three levels, and each builds on the one below. You reach a level only when every check at that level, and at all the levels below it, passes. Think of belt grades: you can't skip one.

- **L1 Credential**: the basics. Turning JSON into the same bytes every time (RFC 8785 JCS), \`eddsa-jcs-2022\` sign and verify, the validity window (an expired or not-yet-valid credential is refused), and replay protection (one credential shown twice to a verifier is accepted once, and the second answer has the code \`nonce_replay\`).
- **L2 Structural-Security**: everything in L1, plus BitstringStatusList revocation, grants that only ever narrow when passed on, the Identity Sidecar's allow and deny behaviour, and a hash-linked audit trail.
- **L3 State Verifiable plus Post-Quantum**: everything in L2, plus the post-quantum proof set (an \`eddsa-jcs-2022\` proof and an \`mldsa44-jcs-2024\` proof over the same document), the Heartbeat renewal chain, and an M-of-N vitals service quorum.

Robotics is a separate profile, Robotics Conformant, not part of L1 to L3.

## Run the self-test

The test runner comes with the package, so it works anywhere once you've installed it:

\`\`\`bash
pip install vouch-protocol
python -m vouch.tools.conformance
\`\`\`

It runs the checks against the SDK, prints pass or fail for each one, then the highest level that fully passes:

\`\`\`
L1
  [PASS] canonicalization: 13 vectors
  [PASS] sign_verify: round-trip and tamper rejection
  ...
Highest fully-passing level: L3
\`\`\`

## The verified badge (coming)

The self-test proves conformance to you. The hosted verifier proves it to everyone else:

1. It sends your implementation fresh random challenges.
2. It checks every answer on its own server, with the Vouch Protocol core.
3. It issues a signed \`VouchConformanceCredential\` for your implementation.

It works out every expected answer itself, so a pass can't be faked by replaying the public test files. Anyone can check Vouch Protocol's signature on the result and run the challenges again.

Until the hosted verifier is live, the [conformance page](/conformance) carries a self-declaration and shows what a verified pass earns.
`,
      },
      {
        id: 'agent-trust-index',
        title: 'The Agent Trust Index',
        summary:
          'A public score of which AI agents can prove who they are. In the first scan, 98.7 percent could not.',
        body: `
This guide explains the Agent Trust Index and how its scores work. Read it when you want to know how your own agent would score, or what the numbers mean.

## What it is

The Agent Trust Index is an open benchmark. It scans public AI agents and asks one question of each: can this agent prove who it is?

It doesn't judge whether an agent is good, safe or useful. It only checks whether the agent has a cryptographic identity (a \`did:web\`) that resolves to a document with a real public key. Think of checking for an ID card, not judging character.

It measures provable identity out in the world. A box ticked in a registry doesn't count.

## The first sweep

The first sweep drew its agents from the public Model Context Protocol registry on 10 June 2026:

- **11,680** unique agents scanned
- **157** publish a resolvable \`did:web\` identity, about **1.3 percent**
- **98.7 percent** cannot prove who they are at all
- **69** of those 157 also carry a usable public key, a full **grade A**

The few that can prove themselves are mostly finance and oracle agents. That fits: agents that handle money are the ones that bother with identity early.

## How scoring works

Each agent is scored out of 100:

- **60 points** for an identity that resolves.
- **40 points** for that identity carrying a usable public key.

A is 90 or above, then B, C, D, and F below 40. An agent with nothing scores zero. The 88 agents that resolve a DID but carry no usable key land around a C.

An identity resolves when the document its domain serves at \`/.well-known/did.json\` names that same DID as its \`id\`. For \`example.com\` the \`id\` has to be exactly \`did:web:example.com\`. A document with another \`id\`, with no \`id\`, or that is not valid JSON (one that holds \`NaN\`, say), earns no points, and nothing in it is counted.

The key earns its 40 points only when the grader can read it: a JWK or a Multikey of type Ed25519, ML-DSA-44, SLH-DSA-SHA2-128s, P-256, P-384, secp256k1 or RSA (2048, 3072 or 4096 bits), with its exact codec and length, and an Ed25519, P-256, P-384 or secp256k1 key must be a real point on its curve. Any other key, or one of the wrong length, earns no key points, and the grade says "the grader can't read this key's format". A private key never counts. Both scored signals come with a reason (in the CLI text, and under \`signals.reasons\` with \`--json\`).

The Agent Trust Index also reads the agent card when the domain has no usable identity. A DID the card names counts only when it belongs to the domain: a \`did:web\` on the same host, or a \`did:key\` that signed the card's \`vouchCredential\` for the card's https URL on that domain. A DID the card only mentions earns nothing.

## How the extra signals are checked

\`vouch grade <domain>\` and the web grader also report three extra signals: post-quantum, revocation and agent card. Each is reported only when the evidence checks out, with a reason beside it (in the CLI text, and under \`signals.reasons\` with \`--json\`).

- **Post-quantum**: a well-formed ML-DSA-44 public key (1312 bytes) controlled by the DID and listed in \`assertionMethod\`.
- **Revocation**: a \`BitstringStatusList\` service whose https endpoint returns a \`BitstringStatusListCredential\` issued by the same DID, inside its validity period, with a decodable \`encodedList\` and an \`eddsa-jcs-2022\` proof that verifies against an \`assertionMethod\` key.
- **Agent card**: \`verified\` when the card's \`vouchCredential\` is issued by the domain's DID, bound to the card URL, and verifies (in the card's A2A extension, when the card lists it), and the card was not changed since; \`declared\` when the card only names a DID, or was changed after it was signed; \`no\` otherwise.

These signals don't change the score: it stays 60 for the DID and 40 for the key. Fix lines say what was found.

Every fetch is https only, to public addresses, with redirects checked again and limits on size and time.

The full method is published at [/agent-trust-index/methodology](/agent-trust-index/methodology/). The data is real and the scan is reproducible.
## Grade your own domain {#vouch-grade}

See how a domain proves who its agent is. Put your domain in place of \`agent.example.com\`:

\`\`\`bash
vouch grade agent.example.com
vouch grade agent.example.com --badge grade.svg
\`\`\`

It prints the grade and how to raise it. \`--badge\` also writes a small picture you can put on a web page. \`--json\` gives the result to a program.
`,
      },
      {
        id: 'verified-contributor',
        title: 'The Verified Contributor badge',
        summary:
          'Get a pull request merged and receive a real, signed credential that says you contributed.',
        body: `
This guide explains the badge you get for contributing to Vouch Protocol, and how anyone can check it. Read it once your first pull request is merged, or before you start one.

## What it is

When a pull request of yours is merged on the [repository](https://github.com/vouch-protocol/vouch), an automated workflow issues you a **Vouch Verified Contributor** credential. It's a real Verifiable Credential, signed by the project with its own protocol. It isn't a decorative image.

## What you receive

- A certificate page at \`vouch-protocol.org/c/<your-handle>/<pr>\`.
- A listing on the [contributors page](https://vouch-protocol.org/contributors).
- A comment on your pull request with the badge, a copy-paste snippet, and the full credential inline.

## The credential

- It carries two signatures, \`eddsa-jcs-2022\` (Ed25519) and \`mldsa44-jcs-2024\` (ML-DSA-44), the same default format every Vouch Protocol SDK produces.
- It's issued by \`did:web:vouch-protocol.org:contributors\`, which links back to the project's root identity \`did:web:vouch-protocol.org\`.
- Badges issued before the move to .org name the project's earlier identity, \`did:web:vouch-protocol.com:contributors\` under the root \`did:web:vouch-protocol.com\`. It's the same issuer with the same keys, and those badges keep verifying. A verifier checks each badge against the DID it names, so a signature made as one name never passes as the other.
- It names the author of the merged commits. So credit stays with the right person, even when a maintainer passes on a contribution for someone else.

## Verify it

It's a normal Vouch Protocol credential, so anyone can check it with the SDK or the hosted verifier:

\`\`\`python
import vouch

# Trust the project root under both of its names.
is_valid, passport = vouch.verify(
    credential,
    trusted_root=["vouch-protocol.org", "vouch-protocol.com"],
)
print(is_valid, passport.sub if is_valid else None)
\`\`\`

The badge carries a chain back to the root, so it checks out against either name of the root and nowhere else. It carries two signatures, Ed25519 and ML-DSA-44, and so does the root's grant inside it, and both are checked. An older badge that names vouch-protocol.com carries the Ed25519 signature alone, so check that one with \`require_post_quantum=False\` added.

Vouch Protocol remembers every short-lived credential it accepts until it expires, so it can't be used twice. Long-lived ones, such as badges, are meant to be shown many times. The contributor credential is long-lived, so it verifies every time it's shown.

## Getting started

New to the project? Pick up a [good first issue](https://github.com/vouch-protocol/vouch/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22). The badge is offered, never required.

## Bugs, ideas and feedback

The badge is for merged pull requests. You can also help without writing code. [Report a bug](https://github.com/vouch-protocol/vouch/issues/new?template=bug_report.yml), [request a feature](https://github.com/vouch-protocol/vouch/issues/new?template=feature_request.yml), [share feedback](https://github.com/vouch-protocol/vouch/discussions/new?category=general) or [ask a question](https://github.com/vouch-protocol/vouch/discussions/new?category=q-a). Report a security problem [privately](https://github.com/vouch-protocol/vouch/security/advisories/new), never in a public issue.
`,
      },
    ],
  },
  {
    id: 'robotics',
    title: 'Robotics',
    domain: 'robotics',
    aliases: ['robotics-capabilities'],
    description:
      'Robots are AI agents with bodies. Give a robot an identity tied to its hardware, and put real numbers on what it may do. Keep evidence nobody can edit, work across fleets, and keep trust working with no connection home.',
    articles: [
      {
        id: 'robotics-getting-started',
        title: 'Getting started with robots',
        summary:
          'What Vouch Protocol does for a robot, and how to give your first robot an identity.',
        body: `
This guide helps you take your first step with a robot: giving it an identity that can't be copied to another machine. Start here before the other robotics guides.

A robot is an AI agent with a body. So everything Vouch Protocol does for software agents still applies: a DID, signed actions, delegation, revocation and heartbeats.

A body brings new questions. Is this the same machine it says it is? How hard may it push, and how fast may it move? What did its camera really see? Who stopped it, and why?

The robotics profile answers each of those with a signed credential. A credential here is a small JSON document with a signature that anyone can check, offline, in any language. A credential signed in Python checks in TypeScript, Go and every other SDK, byte for byte.

The guides in this part group the capabilities by the job they do:

- **Identity, bodies and ownership**: tie a robot to its hardware, record which software it runs, and follow it from one owner to the next.
- **Limits, stops and live trust**: physical limits checked before every move, an emergency stop you can verify, and trust that fades when a robot goes quiet, where the verifier asks for a heartbeat.
- **Evidence, logs and regulations**: a tamper-evident black box, signed sensor frames, and evidence mapped to safety regulations.
- **Fleets, partners and buildings**: robots from different companies working together, door and elevator access, and handoffs between people and robots.
- **Working without a connection**: authority a robot can check with no network at all, in a mine, at sea or in orbit.
- **The ROS 2 action gate**: a ready-made ROS 2 node that lets only signed, in-limits actions reach the actuators.

On a Raspberry Pi, \`pip install vouch-protocol\` works on both 64-bit and 32-bit Raspberry Pi OS with no compiler (see Raspberry Pi in the Python quickstart).

## Python {#robotics-quickstart-python}

\`\`\`bash
pip install vouch-protocol
\`\`\`

A robot makes its own identity with its own key. A hardware root signs a binding that ties that key to the device. A hardware root is a small chip, such as a TPM (trusted platform module) or a secure element, that holds a key the rest of the machine cannot read out. On your laptop, \`SoftwareRootOfTrust\` stands in for the chip.

\`\`\`python
from vouch.keys import generate_identity
from vouch.signer import Signer
from vouch.profiles.robotics import identity

robot = Signer.from_keypair(generate_identity(domain="robot.example.com"))
robot_did = robot.did
root = identity.SoftwareRootOfTrust(kind="TPM")        # production uses the real TPM

cred = identity.mint_robot_identity(robot, root,
    make="Acme Robotics", model="AR-7", serial="SN-000123",
    owner="did:web:owner.example.com")

robot_key = {robot.did: robot.get_public_key_multikey()}    # DID -> key
# The credential carries two proofs, Ed25519 and ML-DSA. The check needs both keys.
robot_mldsa = {robot.did: robot.public_key_mldsa_multikey()}
ok, subject = identity.verify_robot_identity(cred, robot_key, mldsa_keys=robot_mldsa)
assert ok and subject["make"] == "Acme Robotics"
\`\`\`

The check covers two signatures: the robot's own, and the chip's. Copy the identity to other hardware and the chip's signature no longer matches.

The verifier has to know which key belongs to which robot. Pass a map from DID to key, as above.

- A bare key works only for a did:key robot, because a did:key carries its key inside its name.
- A did:key with no key passed verifies only when you pin it (\`robot_did=robot.did\`), or when the verifier's set of trusted issuers names it. So a freshly made did:key can never vouch for itself.
- A set of trusted issuers is a set or list of DIDs, never one string.

The other robotics guides use \`robot\`, \`robot_did\` and \`robot_key\` from this example.

## TypeScript {#robotics-quickstart-typescript}

\`\`\`bash
npm install @vouch-protocol-official/sdk
\`\`\`

\`\`\`ts
import { Signer, generateIdentity } from '@vouch-protocol-official/sdk';
import { SoftwareRootOfTrust, mintRobotIdentity, verifyRobotIdentity } from '@vouch-protocol-official/sdk';

const robot = Signer.fromKeypair(await generateIdentity('robot.example.com'));
const root = new SoftwareRootOfTrust(undefined, 'TPM');   // production uses the real TPM

const cred = await mintRobotIdentity(robot, root, {
  make: 'Acme Robotics', model: 'AR-7', serial: 'SN-000123',
  owner: 'did:web:owner.example.com',
});

const robotKeys = { [robot.getDid()]: await robot.getPublicKeyMultikey() };   // DID -> key
const { ok, subject } = verifyRobotIdentity(cred, robotKeys);
\`\`\`

Function names are camelCase. Everything else matches Python and Go byte for byte.

## Go {#robotics-quickstart-go}

To run the sidecar, use the ready-made binary. \`vouch sidecar\` (Python) and \`vouch-sidecar-ts\` (TypeScript) download the \`vouch-sidecar\` binary for your platform, check its SHA-256 against the hash pinned in the package, and start it. You can also download the binary from a \`sidecar-v*\` release on GitHub, and check it against that release's \`SHA256SUMS\`.

To call the robotics package from your own Go program, build the Go module from a clone. It runs the Rust core through cgo (Go's way of calling C code), so the build needs Rust and a C compiler:

\`\`\`bash
git clone https://github.com/vouch-protocol/vouch
cd vouch/go-sidecar
bash build-native.sh   # builds the Rust core into lib/
# in your own module, next to the clone:
go mod edit -require github.com/vouch-protocol/vouch/go-sidecar@v0.0.0 \\
  -replace github.com/vouch-protocol/vouch/go-sidecar=../vouch/go-sidecar
\`\`\`

\`\`\`go
root, _ := robotics.NewSoftwareRoot(seed, "TPM")
cred, _ := robotics.MintRobotIdentity(robotSigner, root, robotics.MintOptions{
    Make: "Acme Robotics", Model: "AR-7", Serial: "SN-000123",
    Owner: "did:web:owner.example.com",
})
keys := robotics.Keys{Map: map[string]ed25519.PublicKey{robotDID: robotSigner.PublicKeyEd25519()}}
ok, subject := robotics.VerifyRobotIdentity(cred, keys, robotics.VerifyRobotIdentityOptions{})
\`\`\`

Go uses PascalCase names and an options struct. \`Keys\` says where the key comes from: a map of DID to key, a resolver function, or a bare key (accepted only for a did:key robot).

## Browser, Swift, Kotlin, .NET, C and C++ {#robotics-quickstart-languages}

The robotics code lives once, in the Rust core. The WebAssembly build and the native wrappers call that same code.

Their functions take JSON in and give JSON out:

- Keys go in as bytes.
- Binary fields (the hardware attestation, the config hash) go in as multibase strings.
- Everything else goes in as a JSON string.

\`\`\`js
import init, { roboticsMintIdentity, roboticsVerifyIdentity } from '@vouch-protocol-official/core-wasm';
await init();

const params = JSON.stringify({
  robotDid: 'did:web:robot.example.com', make: 'Acme Robotics', model: 'AR-7',
  serial: 'SN-000123', rootKind: 'TPM', rootPublicMultibase: rootMultibase,
  attestation: attestationMultibase, validFrom: new Date().toISOString(),
});
const credJson = roboticsMintIdentity(seedBytesB64, params);
const subjectJson = roboticsVerifyIdentity(credJson, robotPublicKeyB64);  // "null" if invalid
\`\`\`

Swift, Kotlin and Java, .NET, C and C++ get the same functions with the same names (\`roboticsMintIdentity\`, \`roboticsVerifyIdentity\`, \`roboticsBuildScope\`, \`roboticsCheckAction\`, \`roboticsBuildHello\` and so on). Pass the same JSON and key bytes, and a credential built there checks in Python, TypeScript and Go.

## What the wrapper SDKs cover {#robotics-wrapper-sdks}

The .NET, JVM, Swift and C++ SDKs also have a short, easy set of robotics calls, for apps that check robot credentials:

- \`verify_robot_credential\` (a classical proof or the post-quantum proof set, detected for you)
- \`mint_robot_identity\` and \`verify_robot_identity\`
- \`check_conformance\`, with \`build_conformance_attestation\` and \`verify_conformance_attestation\`
- \`verify_passport\`, \`check_signed_physical_action\` and \`sign_robot_post_quantum\`

In .NET, the JVM and Swift, it's a \`VouchRobotics\` class. In C++, it's the \`vouch::robotics\` namespace.

\`\`\`csharp
using VouchProtocol.Core;

bool ok = VouchRobotics.VerifyRobotCredential(credentialJson, ed25519PublicB64);
string report = VouchRobotics.CheckConformance(credentialsJson, "eu-ai-act-high-risk");
\`\`\`

The output is exactly the same, byte for byte, as the reference SDKs. The jobs that run on the robot itself (the handshake, the black box, the physical quorum and the heartbeat) run in Python, TypeScript, Go and the Rust core.
`,
      },
      {
        id: 'robotics-identity-and-bodies',
        title: 'Identity, bodies and ownership',
        summary:
          'Prove which robot this is, what software it ran, and who owns it, from the factory to the scrapyard.',
        body: `
This guide helps you prove the facts of a robot's life: which machine it is, what software ran it, and who owns it now. Use it when a robot changes hands, gets updated, or is involved in an incident.

A robot lives for years. It gets software updates, changes hands, and one day it is scrapped. Each section below makes one part of that life provable.

The examples use \`robot\`, \`robot_did\` and \`robot_key\` from the getting-started guide.

## A hardware-rooted identity {#robotics-identity}

An identity kept in a config file can be copied onto a cloned robot. A \`RobotIdentityCredential\` stops that by tying the robot's key to one physical chip.

It works in three steps:

1. The robot signs its identity credential with its own Ed25519 key. The credential carries its make, model, serial, owner and history.
2. The chip signs the pair "this key, this robot DID". That signature rides inside the credential as \`hardwareRoot.attestation\`.
3. A verifier checks both signatures.

\`\`\`python
from vouch.profiles.robotics import identity

root = identity.SoftwareRootOfTrust(kind="TPM")        # production uses the real TPM
cred = identity.mint_robot_identity(robot, root,
    make="Acme Robotics", model="AR-7", serial="SN-000123",
    owner="did:web:owner.example.com")
ok, subject = identity.verify_robot_identity(cred, robot_key, mldsa_keys=robot_mldsa)
\`\`\`

The check refuses:

- a wrong credential type
- a bad signature
- a missing chip key, or one that isn't Ed25519
- a chip signature that doesn't match

Someone who swaps in their own chip key and signs the credential again still fails, because the chip's signature no longer matches the key and DID.

## Which model and settings it ran {#robotics-provenance}

After an incident, the first question is: what software was in control? Logs can be edited. A \`ModelProvenanceAttestation\` makes the answer a signed record.

It names the model, a fingerprint (hash) of its weights, the safety policy, and a fingerprint of the running settings (\`configHash\`). The config hash is the SHA-256 of the settings, written in one fixed JSON form. So anyone who holds the settings can work it out again and compare.

\`\`\`python
from vouch.profiles.robotics import provenance

config = {"temperature": 0.0, "max_torque": 12.5, "guardrails": ["no_humans_zone"]}
att = provenance.build_provenance_attestation(robot, robot_did=robot_did,
    model_name="openvla-7b", weights_hash="u...",
    safety_policy="did:web:authority#policy-v3", config=config)
ok, subject = provenance.verify_provenance_attestation(att, robot_key, config=config,
                                                    mldsa_keys=robot_mldsa)
\`\`\`

On an over-the-air update, the robot signs a new attestation with a \`supersedes\` link to the old one. The links form a chain, so "what was running at 3 pm on Tuesday" has one answer.

## A passport anyone can scan {#robotics-passport}

A person standing next to a robot wants to know: is this robot legitimate, and what may it do? Often there is no signal.

A \`RobotPassport\` is a small signed credential packed into a \`vouch-passport:\` link for a QR code or an NFC tag. A phone checks the signature on the spot, with no network call.

\`\`\`python
from vouch.profiles.robotics import passport

p = passport.build_passport(robot, robot_did=robot_did, make="Acme Robotics",
    model="AR-7", owner="did:web:owner.example.com",
    authorized_actions=["lift", "carry"], certification="ISO-10218")
uri = passport.encode_passport(p)                     # "vouch-passport:u..."
ok, summary = passport.verify_passport(uri, robot_key, mldsa_keys=robot_mldsa)
\`\`\`

The passport carries a status: active, suspended or decommissioned. A suspended or decommissioned passport still verifies, and the status comes back with it, so the scanner can refuse to work with that robot. An expired or edited passport fails.

## Owners, key changes and retirement {#robotics-lifecycle}

Three signed records cover a robot's life after the factory:

- \`build_ownership_transfer\`: the current owner hands the robot to a new owner. Transfers link up into a chain that \`verify_ownership_chain\` walks.
- \`build_ownership_head\`: the robot signs which transfer it now follows and who owns it. \`verify_ownership_chain\` names a current owner only when this head confirms the end of the chain.
- \`build_key_rotation\`: the robot's current key names its successor. The rotations form a key history (\`verify_key_history\`).
- \`build_decommission\`: the robot is retired, and a verifier should stop trusting it.

\`\`\`python
from vouch.keys import generate_identity
from vouch.signer import Signer
from vouch.profiles.robotics import (build_ownership_transfer, build_ownership_head,
                                     build_key_rotation, build_decommission,
                                     verify_ownership_chain)

seller = Signer.from_keypair(generate_identity(domain="seller.example.com"))
transfer = build_ownership_transfer(seller, robot_did=robot_did, to_owner="did:web:buyer.example.com")

new_key = Signer.from_keypair(generate_identity(domain="robot.example.com")).get_public_key_multikey()
rotation = build_key_rotation(robot, robot_did=robot_did, new_key_multibase=new_key)
retired = build_decommission(seller, robot_did=robot_did, reason="end of service life",
                             final_disposition="recycled")

# The robot confirms the end of the chain, with the verifier's challenge.
head = build_ownership_head(robot, robot_did=robot_did, owner="did:web:buyer.example.com",
                          head_transfer_id=transfer["id"], challenge="check-381")

# The verifier names where the chain starts: the owner the robot began with.
keys = {seller.did: seller.get_public_key_multikey(), **robot_key}
mldsa = {seller.did: seller.public_key_mldsa_multikey(), **robot_mldsa}
ok, owner = verify_ownership_chain([transfer], keys, robot_did=robot_did, origin_owner=seller.did,
                                 custody_head=head, challenge="check-381", mldsa_keys=mldsa)
\`\`\`

A few rules keep the chain honest:

- A transfer counts only when the current owner signed it, so nobody else can hand the robot on.
- A former owner can't show the chain cut short at its own purchase. The robot's fresh head names the newest sale.
- To audit past sales alone, pass \`history_only=True\`. The result then names no current owner.
- A key change counts only when the old key signed it, so the history has no gaps.

## One mind, many bodies {#robotics-embodiment}

An AI agent with its own Vouch Protocol identity can drive one robot body today and another tomorrow. Two questions follow. Is the agent on body B the same one that was on body A? And is it ever on two bodies at once?

- \`build_embodiment\` records "this agent, on this body, from this time", signed by the agent's own key. Each record names the body the agent left (\`from_body\`).
- \`verify_continuity_chain\` checks every link was signed by the same agent key, and returns the current body.
- \`check_no_fork\` checks that no two records put the agent on two bodies at the same time.

\`\`\`python
from datetime import datetime, timedelta, timezone
from vouch.keys import generate_identity
from vouch.signer import Signer
from vouch.profiles.robotics import build_embodiment, verify_continuity_chain, check_no_fork

agent = Signer.from_keypair(generate_identity(domain="agent.example.com"))
start = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=1)

# Body A for 30 minutes, then body B from the moment A's record ends.
a = build_embodiment(agent, agent_did=agent.did, body_did="body-a", body_hardware_root="uA",
                     embodied_at=start, valid_seconds=1800)
b = build_embodiment(agent, agent_did=agent.did, body_did="body-b", body_hardware_root="uB",
                     from_body="body-a", embodied_at=start + timedelta(seconds=1800))
agent_key = {agent.did: agent.get_public_key_multikey()}
agent_mldsa = {agent.did: agent.public_key_mldsa_multikey()}
ok, current_body = verify_continuity_chain([a, b], agent_key, mldsa_keys=agent_mldsa)   # True, "body-b"
no_fork, _ = check_no_fork([a, b])                              # True
\`\`\`

Each earlier record has to still be valid when the next one starts, and no two may overlap. A record with no end date stays open, so a later record on another body counts as a fork.

It mirrors the ownership chain. There, one body passes between owners. Here, one mind passes between bodies.

## Signatures that last as long as the robot {#robotics-pq}

A robot fielded today may run for ten or twenty years. That is longer than today's Ed25519 signatures are expected to stay safe once large quantum computers exist.

\`sign_robot_post_quantum\` adds the post-quantum proof set to a robot credential: an \`eddsa-jcs-2022\` proof and an \`mldsa44-jcs-2024\` proof over the same document, each checkable on its own. ML-DSA-44 is the post-quantum signature from NIST FIPS 204.

- \`verify_robot_credential\` checks a robot credential whether it carries one classical proof or the proof set. So a fleet can move over one robot at a time.
- \`migrate_to_post_quantum\` signs an existing classical credential again with the post-quantum key.

\`\`\`python
from vouch.profiles.robotics import sign_robot_post_quantum, verify_robot_credential, mint_robot_identity, SoftwareRootOfTrust

pq_identity = sign_robot_post_quantum(mint_robot_identity(robot, SoftwareRootOfTrust(kind="TPM"),
                                          make="Acme", model="AR-7", serial="SN-1"), robot)
ok = verify_robot_credential(pq_identity, robot_key,
                             mldsa_public_key=robot.public_key_mldsa_multikey())
\`\`\`

A post-quantum credential passes only when both proofs pass, and the verifier needs the robot's ML-DSA-44 public key.
`,
      },
      {
        id: 'robotics-safe-actions',
        title: 'Limits, stops and live trust',
        summary:
          'Put real numbers on how hard and how fast a robot may move, and stop it when you need to.',
        body: `
This guide helps you keep a robot's movements inside safe limits, and stop it when something goes wrong. Use it before a robot works near people or does anything that can't be undone.

A permission like "operate the arm" says nothing about how hard or how fast. This guide covers the credentials that put real numbers on what a robot may do, and the ways to stop it.

The examples use \`robot\`, \`robot_did\` and \`robot_key\` from the getting-started guide, plus an \`authority\` signer for the operator who sets the rules:

\`\`\`python
from vouch.keys import generate_identity
from vouch.signer import Signer

authority = Signer.from_keypair(generate_identity(domain="authority.example.com"))
authority_key = {authority.did: authority.get_public_key_multikey()}
authority_mldsa = {authority.did: authority.public_key_mldsa_multikey()}
\`\`\`

## Physical limits {#robotics-capability}

A \`PhysicalCapabilityScope\` credential carries the robot's limits: the most force it may apply (in newtons), its top speed, a slower top speed near people, the zones it may enter, and the shift windows it may work in.

Before each move, the controller asks \`check_physical_action\` whether the move fits. It gets back yes or no, and a reason for every limit the move breaks.

\`\`\`python
from vouch.profiles.robotics import (build_physical_scope_credential, verify_physical_scope_credential,
                                     check_physical_action, PhysicalAction)

cred = build_physical_scope_credential(authority, subject_did=robot_did,
    max_force_n=80.0, max_speed_mps=2.0, max_speed_near_humans_mps=0.5, allowed_zones=["cell-3"])
ok, scope = verify_physical_scope_credential(cred, authority_key, mldsa_keys=authority_mldsa)

res = check_physical_action(scope, PhysicalAction(force_n=20.0, speed_mps=1.5,
                                                  near_humans=True, zone="cell-3"))
# res.ok is False: 1.5 m/s is over the 0.5 m/s cap near people
\`\`\`

A scope sets at least one limit, and uses only these names: \`maxForceN\`, \`maxSpeedMps\`, \`maxSpeedNearHumansMps\`, \`allowedZones\` and \`shiftWindows\`. A misspelt name or an empty scope allows nothing.

The move has to give every value the scope limits. If the scope caps force, the move says its force. If it lists zones, the move says its zone. A value left out comes back as \`field_missing: zone\` (or \`force_n\`, \`speed_mps\`, \`time_hm\`), and the move is refused. A limit the scope doesn't name isn't checked, by design.

A move that doesn't say whether a person is near is checked against the slower near-people speed. To say no one is near, say so: \`near_humans=False\` in Python, \`near_humans: Some(false)\` in Rust, \`nearHumans: false\` in TypeScript and JSON, \`NoHumansNear: true\` in Go.

When authority is handed down, \`attenuates(parent, child)\` makes sure it only shrinks. A child that raises a cap, drops a cap, adds a zone or widens a time window is refused.

## Trust that fades when a robot goes quiet {#robotics-liveness}

An identity or limits credential stays valid until someone revokes it. A robot that moves outside its signed limits, or goes dark, should lose trust on its own. The robot heartbeat does that, where the verifier asks for it. It checks each commanded move against the limits. It does not detect drift, wear or tampering on its own.

Every interval, the robot signs a \`RobotHeartbeatCredential\` with a short summary of what it physically did. A \`MotionCollector\` records each commanded move and checks it against the signed limits. Its summary holds:

- the peak force
- the peak speed
- the peak speed near people
- any zone breaches
- one flag, \`withinEnvelope\`: did it stay inside its limits?
- one flag, \`scopeChecked\`: was there a scope it could read in full to check against?

\`\`\`python
from vouch.profiles.robotics import liveness

col = liveness.MotionCollector(scope=scope)
col.record(force_n=12.0, speed_mps=0.4, near_humans=True, zone="cell-3")
hb = liveness.build_robot_heartbeat(robot, session_id="sess-1",
    interval_index=0, motion_digest=col.digest(), interval_seconds=30)
ok, subject = liveness.verify_robot_heartbeat(hb, robot_key, mldsa_keys=robot_mldsa)
live = liveness.is_live(hb)                            # fresh AND within the limits
\`\`\`

\`is_live\` is true only while heartbeats keep arriving on time and the last one was checked against the limits and stayed within them. A stale heartbeat, a breach, or a heartbeat dated too far in the future all turn it false.

So build the \`MotionCollector\` with the robot's limits. A heartbeat whose summary says \`scopeChecked\` false, or leaves it out, never counts as live. With no limits to check against, the summary says nothing about how the robot moved.

## Narrower limits as parts wear {#robotics-wear}

Motors wear, joints loosen and sensors drift. A robot can sign its own wear level over time and work inside tighter limits as it ages.

1. \`build_wear_attestation\` signs a wear level from 0 (as new) to 1 (fully worn), with optional measurements.
2. Each record links to the one before. So \`verify_wear_chain\` reads a history nobody can quietly edit or cut short. The first record must start it, and the newest must be fresh (a day by default, \`max_age_seconds\`).
3. Ask the robot for a reading with your own \`challenge\` before you rely on it.
4. \`attenuate_for_wear\` scales the force and speed caps down by the wear level. The result is a valid narrowing of the original limits.

\`\`\`python
from vouch.profiles.robotics import (build_wear_attestation, verify_wear_chain,
                                     attenuate_for_wear, proof_reference)

w1 = build_wear_attestation(robot, robot_did=robot_did, wear_level=0.1)
w2 = build_wear_attestation(robot, robot_did=robot_did, wear_level=0.3,
                            prev_proof=proof_reference(w1), challenge="check-512")
# Each record carries two proofs, Ed25519 and ML-DSA. The check needs both keys.
ok, latest = verify_wear_chain([w1, w2], robot_key, challenge="check-512", mldsa_keys=robot_mldsa)
narrowed = attenuate_for_wear(scope, latest["wearLevel"])   # caps scaled to 0.7
\`\`\`

## Tied to a place, tied to a time

\`build_geoscoped_grant\` gives a robot authority inside a region. It always needs \`valid_seconds\`, so every grant tied to a place also ends in time.

## The kill switch

An emergency stop should say who pressed it, what it covers and why. A \`KillSwitchCredential\` does that. Give the verifier a list of authorities allowed to stop the robot, and a stop from anyone else is refused.

\`\`\`python
from vouch.profiles.robotics import blackbox

stop = blackbox.build_killswitch_credential(authority, target=robot_did,
    reason="human in path", scope=["arm", "drive"])
ok, subject = blackbox.verify_killswitch_credential(stop, authority_key,
    trusted_authorities={authority.did}, mldsa_keys=authority_mldsa)
\`\`\`

The kill switch stops one robot on the spot. To take away a credential for every verifier, use revocation, covered in the fleets guide.

## Two-person rule {#robotics-quorum}

Some actions are serious enough that no single person should order them alone: large force near a person, or a move that cannot be undone. A physical quorum asks for several approvals first.

Think of a bank vault that needs two keyholders. Each approver signs a \`VouchApproval\` for the same action and robot. \`verify_action_authorization\` counts the different approvers from the approved set, and says yes only when enough of them agreed.

\`\`\`python
from vouch.keys import generate_identity
from vouch.signer import Signer
from vouch.profiles.robotics import build_action_approval, verify_action_authorization

approvers = [Signer.from_keypair(generate_identity(domain=f"approver{i}.example.com")) for i in range(3)]
approver_keys = {a.did: a.get_public_key_multikey() for a in approvers}
approvals = [build_action_approval(a, action_id="weld-7", robot_did=robot_did) for a in approvers[:2]]
approver_mldsa = {a.did: a.public_key_mldsa_multikey() for a in approvers}
authorized, who = verify_action_authorization(approvals, action_id="weld-7", robot_did=robot_did,
    approver_keys=approver_keys, threshold=2, mldsa_keys=approver_mldsa)
\`\`\`

One approver signing twice still counts once. These approvals are all ignored: ones for another action or robot, from outside the set, too old, badly signed, or marked "reject".

## Keeping an AI planner inside the limits {#robotics-vla-loop}

Many robots now hand control to a vision-language-action model (a VLA): a model that looks at camera input, reads an instruction, and proposes the next move. Gemini Robotics ER 2 is one example. The model can propose anything. Three pieces from this part build a loop around it:

1. **Before autonomy**: check the signed model provenance for the exact weights and settings about to run. No match, no autonomy.
2. **Before each move**: run the proposed move through \`check_physical_action\` against the signed limits. A move that breaks a limit is denied, never attempted.
3. **After each decision**: write it, allowed or denied, into the black box.

\`\`\`python
import os
from vouch.profiles.robotics import (verify_provenance_attestation, check_physical_action,
                                     PhysicalAction, BlackBoxLog, verify_blackbox_chain)

# 1. No provenance, no autonomy (att and config come from the identity guide).
ok, _ = verify_provenance_attestation(att, robot_key, config=config, mldsa_keys=robot_mldsa)
assert ok

# 2. Gate the move. 3. Record the decision.
box = BlackBoxLog(os.urandom(32))
proposed = PhysicalAction(speed_mps=1.5, near_humans=True)
result = check_physical_action(scope, proposed)
box.append("actuation_allowed" if result.ok else "actuation_denied", {"reasons": result.reasons})
chain_ok, error = verify_blackbox_chain(box.entries())
\`\`\`

The gate needs nothing from the model. A denied move never reaches the motors.

The full loop runs in \`examples/robotics_vla_accountability_loop.py\`, with TypeScript, Go and Rust versions. The \`check_signed_physical_action\` gate is in every wrapper SDK. On ROS 2, the \`vouch_ros2\` package runs this loop as a node, with signed requests on top (see The ROS 2 action gate).

## Keep a robot live {#robot-liveness}

A robot counts as live only when its heartbeat says its moves were checked against its limits (\`scopeChecked\` true), in every language. So give the motion collector the robot's scope.

\`\`\`python
from vouch.profiles.robotics.liveness import MotionCollector

collector = MotionCollector(scope=scope)
collector.record(force_n=12.0, speed_mps=0.4, near_humans=True, zone="cell-3")
\`\`\`

\`\`\`typescript
const collector = new MotionCollector(scope);
collector.record({ forceN: 12, speedMps: 0.4, nearHumans: true, zone: 'cell-3' });
\`\`\`

The heartbeat must also be recent, hold at least one move and report no move outside the limits. With no setting of your own, a robot may miss 2 heartbeats. In Rust, write \`near_humans: Some(false)\` when no one is near: leaving it out counts as a person near, so the slower speed applies.

New in 5.0.0: the \`scopeChecked\` rule, the grace of 2 and the Rust \`Option<bool>\`.
## Keep a robot in its approved area and speed {#robotics-odd}

An operator can sign where and how fast a robot may run: the zones, a top speed, limits such as wind, and hours. This is often called the operating domain. Then you check what the robot actually saw against it.

\`\`\`python
from vouch.keys import generate_identity
from vouch.signer import Signer
from vouch.profiles.robotics import odd

operator = Signer.from_keypair(generate_identity(domain="operator.example.com"))
robot = Signer.from_keypair(generate_identity(domain="robot.example.com"))

domain_cred = odd.build_odd_credential(
    operator, robot_did=robot.did, allowed_zones=["cell-3"], max_speed_mps=1.0,
    conditions={"maxWindMps": 8},
)
# The check needs both of the operator's public keys.
ok, domain = odd.verify_odd_credential(
    domain_cred,
    {operator.did: operator.get_public_key_multikey()},
    mldsa_keys={operator.did: operator.public_key_mldsa_multikey()},
)
print(ok)

inside = odd.check_in_domain(domain, {"zones": ["cell-3"], "maxSpeedMps": 0.5, "conditions": {"maxWindMps": 3}})
outside = odd.check_in_domain(domain, {"zones": ["yard"], "maxSpeedMps": 1.6, "conditions": {"maxWindMps": 3}})
print(inside.ok)
print(outside.ok, outside.reasons)
\`\`\`

\`\`\`text
True
True
False ['speed_out_of_domain: 1.6 > 1', 'zone_out_of_domain: ["yard"]']
\`\`\`

Every limit in the domain must be reported. A missing value counts as outside. The robot can also sign that it stayed inside, with \`build_odd_conformance\`.

## Check where a robot says it is {#robotics-position}

A robot that moves at most 2 m/s cannot be 100 meters away 10 seconds later. This check catches a position claim that is not physically possible.

\`\`\`python
from vouch.profiles.robotics.localization import kinematically_reachable

# A robot that moves at most 2 m/s was at the dock 10 seconds ago.
for claimed in [(15.0, 0.0, 0.0), (100.0, 0.0, 0.0)]:
    print(claimed, kinematically_reachable(
        prior_position=(0.0, 0.0, 0.0),
        claimed_position=claimed,
        elapsed_seconds=10,
        envelope={"maxSpeedMps": 2.0},
    ))
\`\`\`

\`\`\`text
(15.0, 0.0, 0.0) True
(100.0, 0.0, 0.0) False
\`\`\`

For more, observers can each sign the distance they measured to the robot, and \`location_confirmed\` accepts a position only when enough of them agree. A permission can also hold only inside a region, with \`build_geoscoped_grant\`.
`,
      },
      {
        id: 'robotics-ros2',
        title: 'The ROS 2 action gate',
        summary:
          'A ROS 2 node that lets only signed actions inside the robot\'s limits reach the motors, and records every decision.',
        body: `
This guide helps you put a checkpoint between your robot's planner and its motors on ROS 2. Use it when you want every move signed, inside the robot's limits, and on record.

Think of a guard at a gate who checks each work order before the truck goes through.

\`vouch_ros2\` is a ROS 2 node that sits between a planner and a robot's actuators (the motors and grippers). The planner proposes an action. The gate decides whether it may move the robot. Only actions the gate allows reach the actuator topic.

For each proposed action, it does this, in order:

1. **Checks the request is signed.** Each action arrives as a signed request: a Vouch Protocol credential from a planner the robot trusts, or from a planner holding a grant from an operator the robot trusts. The gate denies a request that was changed after signing, signed by a key the robot doesn't trust, expired, valid for too long, signed for a different robot, or already seen.
2. **Checks the action fits the robot's limits.** Force, speed, speed near people, allowed zones and shift hours, checked with \`check_physical_action\`.
3. **Records the decision.** Every decision, allowed or denied, goes into an encrypted, hash-linked black box. Anyone can check the chain wasn't edited. Only the key holder can read the entries.

It runs on ROS 2 Jazzy (Ubuntu 24.04) and Humble (Ubuntu 22.04). Every change to the package is built and tested in the official \`ros:jazzy\` and \`ros:humble\` containers: \`colcon build\`, \`colcon test\`, then the gate is started with \`ros2 launch\` and driven by a test planner in another process.

## Install and try it {#robotics-ros2-install}

The gate needs \`vouch-protocol\` in the Python that ROS uses. That comes from PyPI. The package itself is copied from the repository into a colcon workspace, and rosdep installs its ROS dependencies:

\`\`\`bash
source /opt/ros/jazzy/setup.bash    # or humble
python3 -m pip install --break-system-packages vouch-protocol   # Ubuntu 24.04; leave the flag out on 22.04
git clone https://github.com/vouch-protocol/vouch.git ~/vouch
mkdir -p ~/robot_ws/src && cp -r ~/vouch/integrations/ros2 ~/robot_ws/src/vouch_ros2
cd ~/robot_ws && rosdep update && rosdep install --from-paths src --ignore-src -y
colcon build --packages-select vouch_ros2 && source install/setup.bash
\`\`\`

The package comes with the self-test planner that the CI job uses:

\`\`\`bash
# Terminal 1: make test keys, then start the gate trusting them.
ros2 run vouch_ros2 vouch_gate_selftest keygen /tmp/planner.json \\
    --operators-out /tmp/operators.json > /tmp/trusted.json
mkdir -p /tmp/status-lists
ros2 launch vouch_ros2 vouch_action_gate.launch.py \\
    trusted_planners_json:="$(cat /tmp/trusted.json)" \\
    trusted_operators_json:="$(cat /tmp/operators.json)" \\
    status_list_dir:=/tmp/status-lists

# Terminal 2: send thirteen test requests and see what the gate did.
ros2 run vouch_ros2 vouch_gate_selftest run --planner /tmp/planner.json --status-dir /tmp/status-lists
\`\`\`

It exits 0 when every request came out as expected.

## Signing requests from your planner {#robotics-ros2-requests}

A request is a Vouch Protocol credential. Its intent:

- says \`actuate\`
- names the robot's DID as the target, and the gate's resource
- carries the action under \`physicalAction\`

\`sign_action_request\` builds one:

\`\`\`python
import json
from vouch_ros2 import sign_action_request

request = sign_action_request(
    planner,                                   # the planner's Signer
    robot_did="did:web:robot-7.example.com",   # the gate's identity.did
    action={"actionId": "a-17", "task": "pick up the cup", "forceN": 20.0,
            "speedMps": 0.3, "nearHumans": True, "zone": "cell-3"},
    valid_seconds=30,
)
publisher.publish(String(data=json.dumps(request)))
\`\`\`

List the planners the robot trusts in \`request.trusted_planners_json\`: a JSON object from each planner DID to its public key (a did:key can have an empty value). The gate refuses to start while it requires signatures (\`request.require_signature\`, on by default) and trusts nobody.

Each action field has one name, in camelCase: \`actionId\`, \`task\`, \`forceN\`, \`speedMps\`, \`nearHumans\`, \`zone\` and \`timeHm\`. A field sent under its old snake_case name is refused, for example \`speed_mps was renamed: use speedMps\`.

A field is optional only when no limit applies to it. Under a speed cap, an action with no \`speedMps\` is refused with \`field_missing: speed_mps\`. An action that says nothing about its speed isn't slow. It's unchecked.

The time a shift window is checked against comes from the robot's own clock, never from the request.

## Letting a planner in through an operator's grant {#robotics-ros2-grants}

Listing every planner on every robot gets out of hand fast. Instead, an operator, such as a fleet owner or site supervisor, can give a planner a grant. Then the robot only has to trust the operator.

It works like a signed work order: "this planner may drive this robot, at most this fast, in these zones, until this time". The planner signs each request under it:

\`\`\`python
from vouch_ros2 import sign_action_request, sign_operator_grant

grant = sign_operator_grant(
    operator,
    planner_did=planner.get_did(),
    robot_did="did:web:robot-7.example.com",
    physical_scope={"maxSpeedMps": 1.0, "allowedZones": ["cell-3"]},
    allowed_tasks=["pick up the cup", "hand cup to operator"],
    valid_seconds=8 * 3600,
)
request = sign_action_request(planner, robot_did="did:web:robot-7.example.com",
                              action={"task": "pick up the cup", "speedMps": 0.3,
                                      "nearHumans": True, "zone": "cell-3"},
                              parent_credential=grant)
\`\`\`

On the robot, list the operator in \`request.trusted_operators_json\`. The gate checks the grant chain from the operator down, with the same Vouch Protocol code every SDK uses. Then it adds three rules:

- **A grant can only narrow the robot.** Its \`physicalScope\` and \`allowedTasks\` may only tighten the robot's own scope and each grant above it. The action must fit all of them.
- **Grants are short.** A grant valid for longer than \`request.max_grant_valid_seconds\` (one day by default) is refused.
- **Revoked grants are refused when the robot can see the list.** A grant with a \`credentialStatus\` is checked against its status list: synced copies in \`request.status_list_dir\` first, then HTTPS when \`request.fetch_status_lists\` is on. A robot that can't reach the list carries on, and the grant's short life limits how long a revoked planner can keep driving. The black box records which it was.

Each grant failure has one fixed reason on the denial topic: \`grant_operator_not_trusted\`, \`grant_chain_malformed\`, \`grant_lifetime_too_long\`, \`grant_expired\`, \`grant_not_for_this_robot\`, \`grant_chain_invalid\`, \`grant_scope_malformed\`, \`grant_widens_scope\`, \`grant_revoked\`, \`grant_status_invalid\` or \`outside_grant\`.

## What the actuators get {#robotics-ros2-payload}

An allowed action goes out on the actuator topic. At the top level it holds only what the gate checked or set:

- \`actionId\`, \`task\`, \`forceN\`, \`speedMps\`, \`nearHumans\`, \`zone\` and \`timeHm\`, each once, in \`camelCase\`
- the \`vouch*\` keys the gate adds

Every other key the planner sent goes, unchanged, under one \`extra\` object. A planner's own key that starts with \`vouch\` is dropped.

\`\`\`json
{
  "task": "pick up the cup",
  "speedMps": 0.3,
  "nearHumans": true,
  "zone": "cell-3",
  "timeHm": "09:30",
  "extra": { "gripper": "soft" },
  "vouchEntryHash": "u3Qy...",
  "vouchPlanner": "did:key:z6Mk...",
  "vouchRequestId": "urn:uuid:..."
}
\`\`\`

**Actuators must read limits only from the top-level fields.** Nothing under \`extra\` was checked. A planner can put \`SPEEDMPS\` or \`limits.speedMps\` there, and the gate doesn't read any of it.

A denied action goes to the denial topic with its reasons, and reaches no actuator.

## Replays across restarts {#robotics-ros2-replay}

The gate remembers each request it accepted in a small file. So a restart doesn't let a captured request in again.

The file is \`request.replay_store_path\`, or \`<blackbox.log_path>.replay\`, or, for a robot with a fixed \`identity.did\`, a file under \`$ROS_HOME/vouch_ros2/\`.

- It holds only live entries.
- Only one gate can use it at a time.
- A store path that's a symbolic link is refused.

A robot with a throwaway identity refuses any request signed before it started (\`request_predates_gate_start\`).

## Checking a black box afterwards {#robotics-ros2-blackbox}

\`blackbox.log_path\` is JSONL, one entry per line, and holds one chain across restarts. You can check the whole file, of any size, using little memory, without the encryption key:

\`\`\`python
from vouch_ros2.core import verify_blackbox_file

ok, problem, entries, head = verify_blackbox_file("/var/log/robot/blackbox.jsonl")
\`\`\`

Nothing in \`vouch_ros2.core\` needs ROS. So the same gate can sit in front of any control system (\`core_from_params\`, then \`gate.evaluate(request_json)\`). Every parameter is in the package's README and \`config/gate_params.yaml\`.
`,
      },
      {
        id: 'robotics-gemini',
        title: 'Gemini Robotics-ER 2',
        summary:
          'Check every tool call from Gemini Robotics-ER 2 before the robot moves, and keep a record of each decision.',
        body: `
This guide helps you put a permission check between Gemini Robotics-ER 2 and your robot. Use it when the model asks for your robot's tools and you want each call checked before anything moves.

Think of a work permit. The operator writes down which jobs the robot may do, where, and how hard. A guard reads the permit before every move.

Vouch Protocol is the permission and record layer. It works alongside the robot's own stop, limits and safety controller, which stay in place. It works in Python, TypeScript, Rust, Go, C++, .NET, Java and Swift, new in 5.0.0.

The guard's entry point in each language: Python \`guard_robot_tools\`, TypeScript \`guardRobotTools\`, Rust \`RobotTools::new\`, Go \`robotics.GuardRobotTools\`, C++ \`vouch::robotics::RobotTools\`, and \`RobotTools\` in .NET, Java and Swift.

## Install {#robotics-gemini-install}

\`\`\`bash
pip install "vouch-protocol[gemini-robotics]"
# TypeScript
npm install @vouch-protocol-official/sdk @google/genai
\`\`\`

## Issue a grant and wrap your tools {#robotics-gemini-wrap}

This runs on your laptop with no robot and no Gemini key:

\`\`\`python
from vouch import AgentIdentity
from vouch.integrations.gemini_robotics import guard_robot_tools, issue_robot_grant, robot_tool

operator = AgentIdentity(persist=False)  # kept in memory, for trying it out
robot = AgentIdentity(persist=False)

# The operator signs what this robot may do, once.
grant = issue_robot_grant(
    operator,
    robot=robot.did,
    tools=["move_arm"],
    area={"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 0.6]},
    limits={"maxForceN": 20, "maxSpeedMps": 0.5},
    rate={"limit": 30, "window": "PT1M"},  # at most 30 calls a minute
    valid_seconds=8 * 3600,
)

@robot_tool(force=0)  # a move pushes on nothing
def move_arm(x: float, y: float, z: float, speed_mps: float) -> str:
    """Move the gripper to (x, y, z) in meters."""
    return "moved"

robot_tools = guard_robot_tools(
    [move_arm],
    robot=robot,
    grant=grant,
    # Grants carry two signatures, Ed25519 and ML-DSA, so the pin names both keys.
    trust={
        operator.did: {
            "ed25519": operator.signer.get_public_key_multikey(),
            "mldsa": operator.signer.public_key_mldsa_multikey(),
        }
    },
    trail="robot-audit.jsonl",
)

print(robot_tools.call("move_arm", {"x": 0.4, "y": 0.4, "z": 0.3, "speed_mps": 0.3}))
# {'output': 'moved'}
print(robot_tools.call("move_arm", {"x": 1.4, "y": 0.4, "z": 0.3, "speed_mps": 0.3}))
# {'error': "Vouch Protocol refused move_arm: the point is outside the robot's allowed
#            work area. The robot did not move, so plan another step."}
\`\`\`

Your tool names, arguments and docstrings stay the same. The guard reads the point from \`x\`, \`y\`, \`z\`, and the force, speed and zone from \`force_n\`, \`speed_mps\` and \`zone\`. Use \`@robot_tool(...)\` to name others or give a fixed value.

No ML-DSA keys yet? Pass \`post_quantum=False\` to \`guard_robot_tools\`, \`check_motor_command\` and \`issue_robot_grant\` (\`postQuantum: false\` in TypeScript). The guard logs a warning, and accepts an operator pinned by the Ed25519 key alone. A pin that names an ML-DSA key still needs that signature.

For a risky tool, add \`@robot_tool(needs_approval=True)\`, and give the guard \`approve=\` (asks a person) and \`approvers=\` (who may say yes). The approval holds for that one call.

New in the next release: the operator can also list the risky tools in the grant itself: \`issue_robot_grant(..., needs_approval=["grip"])\` (\`needsApproval: ['grip']\` in TypeScript). Then every guard under that grant asks a person before a grip, even when the guard's own code does not mark it as risky. We recommend it.

## Give the tools to the model {#robotics-gemini-calls}

ER 2 is a preview model, so make the client on Gemini's preview API (\`v1beta\`). The stable API answers "404 NOT_FOUND" for it:

\`\`\`python
from google import genai
from google.genai import types

client = genai.Client(http_options=types.HttpOptions(api_version="v1beta"))  # reads GEMINI_API_KEY
\`\`\`

For plain calls, pass the wrapped tools as usual:

\`\`\`python
config = types.GenerateContentConfig(tools=robot_tools.tools)
client.models.generate_content(model="gemini-robotics-er-2-preview", contents=task, config=config)
\`\`\`

For the Live API (model \`gemini-robotics-er-2-streaming-preview\`), answer each tool call:

\`\`\`python
async for message in session.receive():
    if message.tool_call:
        responses = await robot_tools.respond_async(message.tool_call)
        await session.send_tool_response(function_responses=responses)
\`\`\`

## New speech and reconnects {#robotics-gemini-supersede}

When a person says something new, a call still waiting is out of date. So tell the guard:

\`\`\`python
robot_tools.supersede()  # whenever you send new text or speech, and after a reconnect
await session.send_realtime_input(text=what_the_person_said)
\`\`\`

The waiting call is refused, and an approval that arrives later does not move the robot. Camera frames alone do not need this. A call already running on the hardware keeps running, so use the robot's own stop for that.

## Stops, image points and hand-offs {#robotics-gemini-more}

- **Stops and revocation.** Give \`stops=\` with \`stop_authorities=\`, and \`status_lists=\` for grants you may revoke.
- **Image points.** For a tool marked \`image_points=True\`, give a \`resolve=\` function that turns the points into meters. Only its answer is checked.
- **Robot's own controller.** A tool marked \`instruction=\` gets a signed order. The controller checks each motor command with \`check_motor_command\`. Give it the robot's pin, both public keys, from the controller's own settings with \`robot_key=\`, for did:key and did:web robots alike. New in the next release: a hand-off step can only do what the tools that run without a person may do, so a grip that needs a person's approval is refused when asked for through the hand-off. When the limits cannot tell a tool that needs approval apart from a hand-off step, setup asks you to mark the hand-off tool \`needs_approval=True\`. Each motor command must say the force and speed these limits name. Under a grant that lists tools needing a person, the controller refuses a hand-off order that does not carry these limits, unless the hand-off tool is on the list itself.

## Send the record to BigQuery {#robotics-gemini-bigquery}

Every decision is already in \`robot-audit.jsonl\`. Turn it into a BigQuery table with two commands:

\`\`\`bash
vouch audit export robot-audit.jsonl --format bigquery --out robot-actions
bq load --source_format=NEWLINE_DELIMITED_JSON mydataset.robot_actions robot-actions.ndjson robot-actions.schema.json
\`\`\`

The export checks the record's hash chain first, and refuses a broken one. \`robot_tools.signed_record()\` gives the same record signed by the robot.

The full guide is in \`docs/integrations/gemini-robotics.md\`. A simulated arm you can run is in \`examples/robotics/gemini_er2_mujoco/\`.
`,
      },
      {
        id: 'robotics-evidence',
        title: 'Evidence, logs and regulations',
        summary:
          'Keep records of what a robot did and saw that nobody can quietly edit, and check them against safety rules.',
        body: `
This guide helps you keep proof of what a robot did and saw. Use it when you'll need to show an insurer, a regulator or a court exactly what happened.

After something goes wrong, people argue about what happened. This guide covers the records that settle it: what the robot did, what it saw, and how that lines up with the rules it has to meet.

The examples use \`robot\`, \`robot_did\` and \`robot_key\` from the getting-started guide.

## The black box {#robotics-blackbox}

The black box is a flight recorder for a robot. Each entry is encrypted, and holds the fingerprint (hash) of the entry before it. Change one entry, drop one, or swap two, and the chain breaks.

The useful part: anyone can check the chain without the key. An auditor can prove nothing was changed, without being able to read what the robot recorded.

\`\`\`python
import os
from vouch.profiles.robotics import blackbox

key = os.urandom(32)
log = blackbox.BlackBoxLog(key)
entry = log.append("motion", {"speed": 1.5, "joint": "elbow"})
ok, error = blackbox.verify_blackbox_chain(log.entries())   # no key needed
payload = blackbox.open_entry(entry, key)                    # needs the key
\`\`\`

The check refuses a gap in the numbering, a broken link, or an entry whose hash doesn't match. The wrong key can't open an entry.

### Long logs

One check reads up to 64 MiB and 1,000,000 entries. Raise that in \`vouch-policy.json\` when a robot records more:

\`\`\`json
{ "version": 1, "robotics": { "maxInputBytes": 268435456, "maxItems": 5000000 } }
\`\`\`

The most you can set is 1 GiB and 50,000,000 entries (256 MiB in the browser build). Past that, check the log in pieces. The core checks one piece at a time and hands back a small state for the next piece. So memory stays small, and the answer is the same as for the whole log:

\`\`\`python
from vouch.profiles.robotics.segments import verify_log_stream

ok, reason = verify_log_stream("blackbox.jsonl")   # one JSON entry per line
\`\`\`

TypeScript has \`verifyLogStream\` and Go has \`VerifyLogStream\`. The same works for the safety and perception logs, and \`check_no_fork_stream\` checks a long embodiment history.

If you store the state between pieces, give the checker a 32-byte \`state_key\`. Then a state that was changed while it was stored is refused.

## A safety record that travels with the robot {#robotics-safety-record}

A robot's safety history usually lives in scattered logs the owner can edit. Insurers, regulators and the next owner need something they can trust without taking anyone's word.

A \`SafetyEventLog\` is a ledger of safety events that you only ever add to: incidents, near misses, manual overrides, kill-switch triggers, limit breaches and maintenance. Each event has a severity, and links to the one before.

\`build_safety_record\` turns a stretch of the ledger into a \`RobotSafetyRecordCredential\`. It holds counts by type and by severity, the period, and the ledger's latest hash.

\`\`\`python
from vouch.keys import generate_identity
from vouch.signer import Signer
from vouch.profiles.robotics import safety_record

inspector = Signer.from_keypair(generate_identity(domain="inspector.example.com"))
log = safety_record.SafetyEventLog()
log.append("near_miss", severity="low", details={"zone": "cell-3"})
log.append("envelope_breach", severity="high")
rec = safety_record.build_safety_record(inspector, robot_did=robot_did, summary=log.summarize())
inspector_key = {inspector.did: inspector.get_public_key_multikey()}
inspector_mldsa = {inspector.did: inspector.public_key_mldsa_multikey()}
# Recount the summary from the ledger...
ok, subject = safety_record.verify_safety_record(rec, inspector_key, entries=log.entries(),
                                               mldsa_keys=inspector_mldsa)
# ...or accept the summary alone from an issuer you trust.
ok, subject = safety_record.verify_safety_record(rec, inspector_key, trusted_issuers={inspector.did},
                                               mldsa_keys=inspector_mldsa)
\`\`\`

\`verify_safety_log\` finds any changed or removed entry. The record is tied to the ledger's latest hash. So a summary that leaves out an incident no longer matches the ledger.

## What the sensors saw {#robotics-perception}

A robot acts on what its sensors report, and that's exactly what gets faked or disputed later. So the robot signs each frame's fingerprint at the moment of capture.

- \`hash_frame\` takes the SHA-256 of a raw frame.
- A \`PerceptionLog\` links each frame record to the one before, like the black box.
- \`build_perception_attestation\` signs one frame's record. It can carry the log's latest hash to cover a whole stretch.

Only hashes are stored, never the frames.

\`\`\`python
from vouch.profiles.robotics import perception

frame_bytes = b"...raw camera frame..."
plog = perception.PerceptionLog()
entry = plog.record(sensor_id="cam-front", modality="camera", frame=frame_bytes)
att = perception.build_perception_attestation(robot, robot_did=robot_did,
    sensor_id="cam-front", modality="camera", frame_hash=entry["frameHash"],
    log_head=plog.head())
# Given the frame, the check works out its hash again and compares.
ok, subject = perception.verify_perception_attestation(att, robot_key, frame=frame_bytes,
                                                    mldsa_keys=robot_mldsa)
\`\`\`

A swapped or edited frame no longer matches its signed hash. \`verify_perception_log\` finds a changed or missing frame in the chain. The modality (the kind of sensor) is one of camera, lidar, radar, depth, thermal or audio.

## Fused sensor data {#robotics-fusion}

A robot rarely acts on one frame. It fuses camera, lidar and radar into one picture of the world (a set of objects, an occupancy grid, a position) and acts on that.

- \`build_fused_attestation\` signs the fused result, together with the list of input frame hashes and the fusion method.
- \`verify_fused_attestation\` checks the signature, and that the inputs and the output match.
- \`verify_fusion_inputs\` checks every input against the robot's signed perception log, and returns any frame that was never recorded.

\`\`\`python
from vouch.profiles.robotics import (build_fused_attestation, verify_fused_attestation,
                                     verify_fusion_inputs, hash_frame, PerceptionLog)

cam, lidar, radar = b"cam frame", b"lidar sweep", b"radar return"
plog = PerceptionLog()
for sensor, modality, frame in [("cam", "camera", cam), ("lidar", "lidar", lidar), ("radar", "radar", radar)]:
    plog.record(sensor_id=sensor, modality=modality, frame=frame)

world_model = b"occupancy grid bytes"
inputs = [hash_frame(cam), hash_frame(lidar), hash_frame(radar)]
att = build_fused_attestation(robot, robot_did=robot_did, fusion_method="occupancy-grid-v1",
                              input_frame_hashes=inputs, fused_output=world_model)
ok, subject = verify_fused_attestation(att, robot_key, fused_output=world_model,
                                       mldsa_keys=robot_mldsa)
inputs_ok, missing = verify_fusion_inputs(att, plog.entries())
\`\`\`

## People in the frame {#robotics-consent}

A robot in a shared space films people by accident. It should be able to show why a capture was allowed, without storing anything that identifies anyone.

\`build_consent_evidence\` has the robot tie the hash of one capture to a reason: \`explicit-consent\`, \`posted-notice\`, \`legitimate-interest\` or \`redacted\`.

For explicit consent, a bystander signs a consent token with \`build_consent_token\`, over the hash of that one capture and that one robot. So the token can't be reused for other footage.

\`\`\`python
from vouch.keys import generate_identity
from vouch.signer import Signer
from vouch.profiles.robotics import hash_capture, build_consent_token, build_consent_evidence, verify_consent_evidence

person = Signer.from_keypair(generate_identity(domain="person.example.com"))
frame = b"...capture bytes..."
ch = hash_capture(frame)
token = build_consent_token(person, bystander_did=person.did, capture_hash=ch,
                            robot_did=robot_did, valid_seconds=3600)
ev = build_consent_evidence(robot, robot_did=robot_did, capture_hash=ch,
                            basis="explicit-consent", consent_tokens=[token])
# Each credential carries two proofs, Ed25519 and ML-DSA. A check needs both keys.
mldsa = {robot.did: robot.public_key_mldsa_multikey(), person.did: person.public_key_mldsa_multikey()}
ok, subject = verify_consent_evidence(ev, robot_key, capture=frame, consent_tokens=[token],
                                      bystander_keys={person.did: person.get_public_key_multikey()},
                                      mldsa_keys=mldsa)
\`\`\`

## Certified safety stacks such as NVIDIA Halos {#robotics-halos}

A certified safety stack such as NVIDIA Halos shows a design is safe. What one robot actually did in service is a separate record. This keeps that record, and ties it to the robot and to the certified setup it ran on.

\`SafetyEventRecorder\` writes each safety event into the encrypted black box. Each event is tagged by where it came from: the safety monitor, the event integrator, the decision maker, the sensor pipeline, emergency stops and operator actions.

\`build_safety_evidence\` has the robot sign a \`HalosSafetyEvidenceCredential\`. It seals the black box's latest hash and entry count, along with the certified stack (the compute module, the safety operating system version and the safety applications).

\`\`\`python
import os
from vouch.profiles.robotics import SafetyEventRecorder, build_safety_evidence, verify_safety_evidence

rec = SafetyEventRecorder(os.urandom(32))
rec.record("SAIM", "camera_blockage_cleared", {"cam": 2})
rec.record("SDM", "slow_stop", {"reason": "out_of_distribution"})
ev = build_safety_evidence(robot,
    halos_stack={"igxSom": "igx-som-1", "halosCore": "halos-os-1", "blueprint": ["SAIM", "SEI", "SDM"]},
    window={"from": "2026-12-01T08:00:00Z", "to": "2026-12-01T16:00:00Z"}, recorder=rec)
ok, subject = verify_safety_evidence(ev, robot_key, entries=rec.entries(), mldsa_keys=robot_mldsa)
\`\`\`

Given the entries, the check confirms the chain is whole, its length matches the sealed count, and its last hash matches the sealed one. A record that was edited, cut short, added to or reordered is refused. The entries stay encrypted the whole time.


### Try it yourself

The [Halos safety-evidence demo](/demos/halos/) shows this step by step in your browser. To do the same on your own machine, install with \`pip install vouch-protocol\`, then save this as a file and run it with Python. It's [examples/demos/halos.py](https://github.com/vouch-protocol/vouch/blob/main/examples/demos/halos.py), which runs on every change to the repo.

{{demo-snippet:halos}}
## Checking against safety regulations {#robotics-conformance}

Regulators and buyers ask whether a robot meets ISO 10218, ISO/TS 15066, the EU Machinery Regulation, the EU AI Act or UL 3300. Usually that answer lives in documents no machine can check.

A conformance profile maps a regulation's clauses to the Vouch Protocol credentials that cover them. Think of a checklist where every tick points at a signed record.

1. \`check_conformance(credentials, profile_id)\` goes clause by clause, and says which ones the robot's credentials satisfy, citing each clause.
2. An assessor then signs an attestation over that report.

The built-in profiles are \`iso-10218\`, \`iso-ts-15066\`, \`eu-machinery-2023-1230\`, \`eu-ai-act-high-risk\` and \`ul-3300\`.

\`\`\`python
from vouch.keys import generate_identity
from vouch.signer import Signer
from vouch.profiles.robotics import check_conformance, build_conformance_attestation

assessor = Signer.from_keypair(generate_identity(domain="assessor.example.com"))
assessor_key = {assessor.did: assessor.get_public_key_multikey()}
assessor_mldsa = {assessor.did: assessor.public_key_mldsa_multikey()}
# The robot's own credentials, from the other guides.
credentials = [identity_cred, provenance_att, scope_cred, safety_rec]

report = check_conformance(credentials, "eu-ai-act-high-risk", robot_did=robot_did)
print(report["conforms"], report["satisfiedCount"], "/", report["totalCount"])
print(report["citations"])   # how well-sourced each clause reference is

attestation = build_conformance_attestation(assessor, robot_did=robot_did, report=report)
\`\`\`

Each requirement says how well-sourced its clause reference is, and the report adds them up under \`citations\`:

- \`verified-primary\`: read from the official text
- \`unverified-secondary\`: the clause number comes from secondary sources
- \`descriptive\`: a topic name, with no clause number to look up

The summary travels inside the signed attestation.

"CONFORMS" means the credentials cover the clauses the profile maps. That is a narrower statement than legal compliance, and the profiles are a reference mapping, not legal advice. Confirm each mapping against the current regulation for your market. \`docs/robotics-conformance-crosswalk.md\` notes the open questions clause by clause.

The report is the same in every language for the same credentials. The attestation carries the report and a fingerprint of it, so \`verify_conformance_attestation\` refuses a report changed after signing.

## A full evidence pack {#robotics-evidence-pack}

The evidence pack puts it all together. A robot gathers the credentials it already holds and runs them through all five profiles at once:

- its hardware-rooted identity
- its model provenance
- its physical limits
- a safety record tied to its ledger
- a heartbeat whose motion digest shows the last interval stayed within the limits (ISO/TS 15066 asks for continuous monitoring)
- perception provenance for a captured frame (UL 3300 asks about sensing integrity)

\`\`\`python
from vouch.profiles.robotics import check_conformance, build_conformance_attestation, verify_conformance_attestation

for pid in ["eu-ai-act-high-risk", "iso-10218", "iso-ts-15066", "eu-machinery-2023-1230", "ul-3300"]:
    report = check_conformance(credentials, pid, robot_did=robot_did)
    att = build_conformance_attestation(assessor, robot_did=robot_did, report=report)
    ok, subject = verify_conformance_attestation(att, assessor_key, mldsa_keys=assessor_mldsa)
    print(pid, report["conforms"], ok)
\`\`\`

Each clause comes back satisfied, or with exactly what's missing named. The flow runs in Python, TypeScript, Go and Rust with identical report fingerprints, and the Swift, JVM, .NET and C++ SDKs check packs too. \`examples/robotics_ai_act_evidence_pack.py\` runs every step, end to end.
`,
      },
      {
        id: 'robotics-fleets',
        title: 'Fleets, partners and buildings',
        summary:
          'Let robots from different companies work together, open doors, hand off work, and be switched off when needed.',
        body: `
This guide helps robots work safely with others: other companies' robots, buildings, and people. Use it when your robots leave their own little world.

Robots rarely work alone. They meet robots from other fleets, open doors in buildings they don't own, and pass work to people and back. This guide covers the credentials for those moments.

The examples use \`robot\`, \`robot_did\` and \`robot_key\` from the getting-started guide. The door example needs release 5.0.0 or later.

## Meeting a robot from another fleet {#robotics-handshake}

Two robots from different companies meet and need to work together. Each must know the other is who it says it is, and both must agree on a small, safe set of joint actions. There's no middleman to ask.

Think of two contractors on a job site who show their badges and agree who does what before they start.

The handshake is three signed messages:

1. **HELLO**: robot A proposes a list of actions and sends a fresh random number (a nonce).
2. **ACCEPT**: robot B checks A's signature and checks A's domain against its own trust policy. It then signs an acceptance. The agreed scope is the overlap of what A proposed and what B offers, never the combined list.
3. **CONFIRM**: robot A checks the acceptance, checks that its nonce came back, and signs a confirmation.

\`\`\`python
from vouch.keys import generate_identity
from vouch.signer import Signer
from vouch.profiles.robotics import handshake

a = Signer.from_keypair(generate_identity(domain="robot-a.example.com"))
b = Signer.from_keypair(generate_identity(domain="robot-b.example.com"))
a_keys = {a.did: a.get_public_key_multikey()}
b_keys = {b.did: b.get_public_key_multikey()}
# Each message carries two proofs, Ed25519 and ML-DSA. A check needs both keys.
a_mldsa = {a.did: a.public_key_mldsa_multikey()}
b_mldsa = {b.did: b.public_key_mldsa_multikey()}

policy = handshake.TrustPolicy(trusted_domains={"robot-a.example.com"})
hello = handshake.build_hello(a, proposed_scope=["lift", "carry", "scan"], peer_did=b.did)
accept = handshake.build_accept(b, hello=hello, hello_public_key=a_keys,
    policy=policy, offered_scope=["carry", "scan", "weld"], mldsa_keys=a_mldsa)
ok, session = handshake.verify_accept(accept, b_keys, hello=hello, expected_nonce=hello["nonce"],
    mldsa_keys=b_mldsa)
# session.scope == ["carry", "scan"]  (the overlap)
\`\`\`

A trust policy names a did:web by its domain, and a bare domain trusts that one DID only.

- \`"partner.example.com"\` trusts \`did:web:partner.example.com\` and nothing under it.
- To trust a DID with a path, add the path after a colon: \`"partner.example.com:team"\`.
- A did:webvh DID is trusted under the same name.

A HELLO names the robot it's for (\`peer_did\`). A HELLO addressed to nobody is accepted only when the side that checks the ACCEPT also holds a \`TrustPolicy\` that trusts the responder.

An ACCEPT must be no more than 300 seconds old, and the session it grants lasts at most 3600 seconds.

## Doors, elevators and chargers {#robotics-access}

Physical access is usually a shared badge, key or code. It can't be limited to one robot, one door and one time window, and it leaves no record of which robot used it.

An access grant fixes that:

1. The building operator signs an \`InfrastructureAccessGrant\` with \`build_access_grant\`: this robot, this resource, these operations, this zone, for this long.
2. The robot signs an \`InfrastructureAccessRequest\` for one operation with \`build_access_request\`, and names the zone it is in.
3. The door (or elevator, or charger) runs \`authorize_access\` on the spot, offline. It opens only when both signatures check out, the grant is current, both name the same robot and resource, the operation is allowed, and the request comes from the grant's zone.

\`\`\`python
from vouch.keys import generate_identity
from vouch.signer import Signer
from vouch.profiles.robotics import build_access_grant, build_access_request, authorize_access

operator = Signer.from_keypair(generate_identity(domain="building.example.com"))
grant = build_access_grant(operator, robot_did=robot_did, resource="door-3",
                           operations=["open", "close"], zone="cell-3", valid_seconds=3600)
request = build_access_request(robot, robot_did=robot_did, resource="door-3",
                               operation="open", zone="cell-3")
seen_nonces = set()   # the door's memory of used requests: each works once
result = authorize_access(grant, request, {operator.did: operator.get_public_key_multikey()},
                          robot_key, seen_nonces=seen_nonces,
                          mldsa_keys={operator.did: operator.public_key_mldsa_multikey(),
                                      **robot_mldsa})   # result.ok is True
\`\`\`

The signed grant and request together are a record of who opened what. \`attenuates_grant\` checks that a grant handed down only narrows what it came from.


### Try it yourself

The [robotics demo](/demos/robotics/) shows this step by step in your browser. To do the same on your own machine, install with \`pip install vouch-protocol\` (release 5.0.0 or later), then save this as a file and run it with Python. It's [examples/demos/robotics.py](https://github.com/vouch-protocol/vouch/blob/main/examples/demos/robotics.py), which runs on every change to the repo.

{{demo-snippet:robotics}}
## Handoffs between people and robots {#robotics-custody}

A person picks an item, hands it to a robot, and that robot hands it to another. If the item arrives damaged, which hop was it?

Each handoff is two signatures, like signing for a parcel:

1. The one letting go signs a release (\`build_release\`).
2. The one taking over signs the handoff (\`build_handoff\`), with the release inside it. So whoever takes responsibility signs for it.

Each receiver becomes the next one to let go. A condition, such as "intact", can be noted at each step.

\`\`\`python
from vouch.keys import generate_identity
from vouch.signer import Signer
from vouch.profiles.robotics import build_release, build_handoff, verify_handoff_chain, locate_condition_change

picker, robot_a, robot_b = (Signer.from_keypair(generate_identity(domain=d))
                            for d in ["picker.example.com", "robot-a.example.com", "robot-b.example.com"])

release1 = build_release(picker, task_id="tote-42", to_actor=robot_a.did)
h1 = build_handoff(robot_a, task_id="tote-42", from_actor=picker.did, to_actor=robot_a.did,
                   condition="intact", release=release1)
release2 = build_release(robot_a, task_id="tote-42", to_actor=robot_b.did)
h2 = build_handoff(robot_b, task_id="tote-42", from_actor=robot_a.did, to_actor=robot_b.did,
                   condition="damaged", release=release2, prev_handoff_id=h1["id"])

keys = {s.did: s.get_public_key_multikey() for s in (picker, robot_a, robot_b)}
mldsa = {s.did: s.public_key_mldsa_multikey() for s in (picker, robot_a, robot_b)}
ok, current_holder = verify_handoff_chain([h1, h2], keys, task_id="tote-42", origin_actor=picker.did,
                                          mldsa_keys=mldsa)
change = locate_condition_change([h1, h2])   # the item changed while robot A held it
\`\`\`

- \`verify_handoff_chain\` needs the task and the actor it started with.
- \`holder_at\` says who held the item at a given time.
- \`locate_condition_change\` names the hop where its condition changed.

## Revoking a credential or a whole robot {#robotics-revocation}

The kill switch stops one robot on the spot. A leaked key, or a grant that should never have been issued, needs to be cancelled for every verifier. Robots get the same two levels of revocation as every Vouch Protocol agent.

- **One credential**: \`attach_credential_status\` adds a status entry to a robot credential and signs it again. The entry points at one slot in a published status list. Turn that slot on and the credential is revoked. \`check_credential_status\` reads it.
- **The whole robot**: for a stolen key or a captured robot, the \`RevocationRegistry\` revokes the robot's DID, and every credential under it stops working.

\`\`\`python
from vouch.profiles.robotics import revocation

cred = revocation.attach_credential_status(scope_cred, authority,   # its issuer signs it again
    status_list_credential="https://fleet.example/status/1", status_list_index=42)
revoked = revocation.check_credential_status(cred, status_list_cred)   # reads the bit

reg = revocation.RevocationRegistry(check_remote=False)
await reg.revoke(robot_did, reason="hardware captured")               # the whole robot
\`\`\`

\`check_credential_status\` says "revoked" only when the status entry matches the list and the slot is on. Check the status list's own signature first.

A robot DID is an ordinary DID, so the registry works for robots exactly as it does for software agents.
`,
      },
      {
        id: 'robotics-disconnected-ops',
        title: 'Working without a connection',
        summary:
          'Let a robot check its authority with no network at all, from a warehouse aisle to orbit.',
        body: `
This guide helps a robot keep working safely when it can't reach home. Use it for robots in mines, at sea, underground or in space, or anywhere the network drops out.

A robot down a mine, under water, in a tunnel or in orbit can't call home before it acts. A round trip may be impossible, or simply too slow for a decision that has to happen now.

Vouch Protocol credentials check offline against keys the robot already holds. So two robots can recognise each other and pass authority between them with no connection home. The same tools serve a warehouse aisle and a satellite.

The examples use \`robot\`, \`robot_did\` and \`robot_key\` from the getting-started guide.

## A lease the robot checks offline {#robotics-lease}

A \`DelegationLeaseCredential\` is a short-lived grant the robot can check entirely on its own. Think of a day pass: it says what you may do and until when, and the guard can check it without phoning anyone.

It limits what the robot may physically do (force, speed, speed near people, zones) for a fixed window, and it carries everything needed to check it.

\`\`\`python
from vouch.keys import generate_identity
from vouch.signer import Signer
from vouch.profiles.robotics import build_delegation_lease, verify_delegation_lease, lease_permits, PhysicalAction

authority = Signer.from_keypair(generate_identity(domain="authority.example.com"))
authority_keys = {authority.did: authority.get_public_key_multikey()}

lease = build_delegation_lease(authority, robot_did=robot_did, lease_id="shift-42",
    scope={"maxForceN": 80.0, "allowedZones": ["cell-3"]}, valid_seconds=3600)
authority_mldsa = {authority.did: authority.public_key_mldsa_multikey()}
ok, subject = verify_delegation_lease(lease, authority_keys, expected_robot=robot_did,
                                      mldsa_keys=authority_mldsa)
allowed = lease_permits(subject, PhysicalAction(force_n=10.0, zone="cell-3"), lease,
    public_key=authority_keys, mldsa_keys=authority_mldsa)
\`\`\`

An expired lease, or one that isn't valid yet, fails.

Leases can nest, and each one can only narrow the one above it. A sub-lease that adds force, a zone or time is refused.

## Trust at the disconnected edge, including space {#robotics-disconnected}

Here is what runs offline, using pieces from the other robotics guides:

- **Recognising each other**: two robots run the three-message handshake and agree a joint scope. See the fleets guide.
- **Carrying authority**: a lease (above) and a scannable passport let a robot prove what it may do while out of contact.
- **Proving what it saw**: signed perception records tie each frame to the robot's key.

One thing still has to happen before the robot leaves: it needs the keys it will trust, loaded while it has a connection. There's no trust without some starting point, and those keys are that starting point. What Vouch Protocol removes is the round trip at the moment of decision.

The hard part is revocation. A disconnected robot holds a copy of the status list from its last contact. A credential revoked after that contact still looks fine.

\`vouch.status.list.evaluate_freshness\` handles this. It weighs the age of the copy against how serious the action is, and says no when the copy is too old. Like milk in the fridge: fine for cooking after a few days, not for a baby's bottle.

The robot uses its own clock (\`now=\`), never a time the credential claims.

\`\`\`python
from datetime import datetime, timezone
from vouch.status.list import evaluate_freshness, CONSEQUENCE_CRITICAL

snapshot = None   # the BitstringStatusListCredential synced at last contact, if any
now = datetime.now(timezone.utc)
verdict = evaluate_freshness(tier=CONSEQUENCE_CRITICAL, snapshot=snapshot, now=now)
if verdict.allow:
    ...   # and the credential's bit is not set: go ahead
\`\`\`

The default limits, which a deployment can change:

| Tier | How old the copy may be | Example |
|---|---|---|
| routine | 30 days | a telemetry beacon |
| sensitive | 24 hours | a data handoff |
| critical | 1 hour | a physical maneuver |

It says no whenever things are unclear:

- An unknown tier counts as critical.
- A copy past its own end date, or with a broken start date, counts as missing.
- With no copy, only routine actions go ahead.
- A known revocation always says no.

To see it work, run \`examples/disconnected_exchange_demo.py\`. It completes an offline exchange over a simulated slow link with networking switched off, so nothing can call home. The design is written up in \`docs/dtn-bounded-staleness-revocation.md\`.

## More tools for the far edge

These modules go further, for spacecraft and other long-distance links. Each one is a signed credential or a fixed check anyone can run again:

- \`vouch.profiles.robotics.freshness\`: a freshness token tied to a network epoch, and trust that decays step by step
- \`vouch.profiles.robotics.presence\`: proof that a node is where it says, from radio range and Doppler shift
- \`vouch.profiles.robotics.geoscope\`: authority limited to a region, where regions can only shrink
- \`vouch.profiles.robotics.quorum_trust\`: swarm quarantine, updates accepted by a quorum, and offline key continuity
- \`vouch.profiles.robotics.dtn_revocation\`: dead-man revocation and a carried proof of validity
- \`vouch.profiles.robotics.localization\`: proof of location from several observers, and a check that a claimed move is physically possible
- \`vouch.profiles.robotics.edge_trust\`: signed time quality, autonomy limits that follow the link quality, and authority that narrows as integrity risk rises
- \`vouch.profiles.robotics.perception_consensus\`: sensor agreement that tolerates faulty nodes, and standing earned through mutual checks
- \`vouch.profiles.robotics.bundle\`: credentials tied to Delay-Tolerant Networking bundles and their custody

Real hardware plugs in through \`vouch.profiles.robotics.hardware\`. It has:

- the sensor interfaces: \`NavigationSource\`, \`RangeSensor\`, \`DopplerSensor\`, \`PointingSource\`, \`ClockSource\`, \`EpochSource\`, \`IntegrityMonitor\`
- a simulated version of each
- adapters that feed live readings to the same checks

See \`examples/hardware_seam_demo.py\` and the driver skeleton in \`examples/hardware_drivers/\`.

The movement check works out real orbits (two-body orbit propagation, in \`vouch.profiles.robotics.orbital\`). The carried proof of validity uses a sparse Merkle accumulator (\`vouch.profiles.robotics.accumulator\`).
`,
      },
    ],
  },
];
