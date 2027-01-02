# Quickstart

The 5-minute quickstart below is the fastest way to see every part work
together. After it, there are two more quick ways to start: make an agent sign
every tool call with one line of code, or sign a single credential by hand.

## 5-minute quickstart, in Python and TypeScript

In 5 minutes you go from nothing to a working result. You make an identity, sign a credential, and check it. Then you give a helper a job card from one prompt, and watch a guard refuse a call the card does not allow.

Everything runs on your own computer. You need no domain and no server. It needs Vouch Protocol 5.0.0 or newer (the TypeScript SDK 6.0.0 or newer).

### Step 1: install

```bash
pip install vouch-protocol                # Python, and the vouch command
npm i @vouch-protocol-official/sdk        # TypeScript
```

The `vouch` command comes with the Python package. For TypeScript, install both: pip gives you `vouch init`, npm gives you the SDK.

### Step 2: make your identity

```bash
vouch init
```

It prints your new DID, the name others know you by. Yours is different:

```
🔑 NEW AGENT IDENTITY GENERATED

DID: did:key:z6MknVDoE9wyyV6CmQg9RKSHP8fCzRgEVNyGeLp8EkJ1iShQ
```

Your identity holds two keys. One is Ed25519, the signature in wide use today. The other is ML-DSA, which is built to hold up against quantum computers. Your computer's own vault keeps the lock (the macOS Keychain, Windows, or the keyring or TPM on Linux), so there is nothing to type.

No vault on this computer, such as a server or a container? Then `vouch init` asks you for a passphrase to lock the key with, even with `--yes`. In a script, with no terminal, it stops and prints the command to run. To try things out with no lock, run `vouch init --no-passphrase`. It saves the identity in a file only you can read.

### Step 3: sign a credential

A credential is a signed note that says what your agent did. It now carries both signatures by default.

```python
from vouch import AgentIdentity

me = AgentIdentity.load()  # the identity `vouch init` saved
credential = me.sign(action="read", target="crm", resource="customers/7")
print("Signatures:", ", ".join(proof["cryptosuite"] for proof in credential["proof"]))
```

```
Signatures: eddsa-jcs-2022, mldsa44-jcs-2024
```

### Step 4: check it

```python
ok, passport = me.verify(credential)
print("Valid:", ok, "| signed by me:", passport.issuer == me.did)
```

```
Valid: True | signed by me: True
```

### Step 5: give a helper a job card from one prompt

A job card is a permission for one job. You write one prompt, and Vouch Protocol drafts the card. You read it and say yes once. It uses plain word rules, no AI model.

```python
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
```

You see the card. The prompt asked for 3 lookups, so the helper gets 3. It never asked for a delete, so a delete waits for your yes:

```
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
```

"This agent" is the helper, and its DID ends differently in yours. The last line shows because this run used `vouch init --no-passphrase`.

You also see a note on stderr: `AgentIdentity minted identity did:key:... (did:key, in memory only, not persisted)`. It is about the helper. A helper is made for one run and never saved, so this note is expected.

### Step 6: watch a call outside the card get refused

A guard stands in front of your tools and checks every call. It trusts cards you sign, so it pins both of your keys.

```python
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
```

```
Look up customer 1: ALLOWED
Look up customer 2: ALLOWED
Look up customer 3: ALLOWED
Look up customer 4: REFUSED: This kind of action has used up its number on the job card, for the agent and all its helpers. The rest of the work can go on, and the owner can allow one more with vouch job approve.
Delete customer 1: REFUSED: The job card says this action needs the owner's yes first. Wait for the owner to approve the request, then sign the call again.
```

Three lookups go through. The 4th is over the card's limit, and the delete needs your yes, so the guard refuses both. The guard also writes one line per call to its log (stderr), such as `DENY ... job limit reached`.

All of it is in one file: [examples/quickstart_5min.py](https://github.com/vouch-protocol/vouch/blob/main/examples/quickstart_5min.py). Run `vouch init` once, then `python examples/quickstart_5min.py`.

### The same in TypeScript

Run `vouch init` first, as in step 2. Then save this as `quickstart.mjs` and run `node quickstart.mjs`:

```js
import { AgentIdentity, Guard, MemoryJobStore, policyFromObject } from '@vouch-protocol-official/sdk';

// Steps 3 and 4: sign with two signatures, then check
const me = await AgentIdentity.load(); // the identity `vouch init` saved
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
  return decision.allowed ? 'ALLOWED' : `REFUSED: ${decision.help ?? decision.reason}`;
}
for (let n = 1; n <= 4; n++) {
  console.log(`Look up customer ${n}:`, await ask('look_up_customer', { customer_id: `C${n}` }));
}
console.log('Delete customer 1:', await ask('delete_customer', { customer_id: 'C1' }));
```

It prints the same lines as the Python steps, with `Valid: true | signed by me: true` in lower case.

If `vouch init` kept the lock in your computer's vault, TypeScript opens it through the `vouch-sidecar` program. When that program is missing, `AgentIdentity.load()` says so, and the first `npx vouch-sidecar-ts` run downloads it.

### What you just did

- Made one identity with two keys.
- Signed a credential with both signatures, and checked it.
- Turned one prompt into a job card, and said yes once.
- Saw the guard let 3 lookups through, and refuse the 4th and the delete.

Next: write the card's limits yourself (`vouch job --limits card.yaml`), or put a guard in front of a real MCP server with [the first lesson](https://github.com/vouch-protocol/vouch/blob/main/docs/lessons/first-protected-mcp-server.md).

## Fastest start, no code

Use this if you want Vouch Protocol working without writing any code.

```bash
# Install on Linux or macOS (on Windows: pip install vouch-protocol)
curl -fsSL https://vouch-protocol.org/install.sh | sh

# Run vouch with no arguments and choose from the menu
vouch
```

The menu covers the two common goals:

- signing your git commits (you get a verified badge on GitHub)
- giving an agent its own identity

For a full agent setup with recommended defaults and no questions, run:

```bash
vouch onboard --quick
```

That one command writes:

- a working identity
- a policy file (`vouch-policy.json`)
- a verifier
- a heartbeat config
- a did.json that lists the Ed25519 key

It also prints the command that starts the sidecar with the policy.

It signs with both proofs: did.json also lists the post-quantum key
(`#key-2`). Add `--no-post-quantum` only for an Ed25519-only setup.

When you're ready to write code against the SDK, carry on below.

## Python: make an agent sign every tool call (one line)

```bash
pip install vouch-protocol
vouch init --yes        # provisions and saves an identity, prints the next line
vouch whoami            # prints its DID, on one line
```

**What `vouch init` makes.** On its own, it makes a did:key. The DID carries its
Ed25519 public key, so it needs nothing hosted. Signed calls carry a second
(ML-DSA) signature too, so anyone who has your two public keys can check them
offline. Running it again keeps the same identity.

It asks for no passphrase. The identity file in `~/.vouch/keys` is sealed, and its lock is kept in the computer's own vault (macOS Keychain, Windows DPAPI, or the TPM or desktop keyring on Linux), so it opens for you on this computer with nothing to type. The file alone is no backup: export one with `vouch keys convert --from-keystore <did> --out <file>`. With no vault (CI, containers), set `VOUCH_KEY_PASSPHRASE` or pass `--no-passphrase`.

`vouch init --domain agent.example.com` makes did:web:agent.example.com instead.
Verifiers read its key from the DID document at
https://agent.example.com/.well-known/did.json. `vouch did-document --out did.json`
writes that file for you to host.

**Which identity is used.**

- With one saved identity, every `vouch` command, `sign_tools` and the sidecar
  use it.
- With several, name the one to use with `--did` or `VOUCH_DID`.
- With several and none named, the command refuses and lists them.
- A passphrase-locked identity opens with `VOUCH_KEY_PASSPHRASE`.
- To use a key from somewhere else, set `VOUCH_KEY` (a key file,
  `kms:aws:<key>`, or the key itself).
- `vouch init --env` prints the two `export` lines for a saved identity.

**When the identity can't be used** (several saved and none named, locked with no
passphrase set, or damaged), a call through `sign_tools` doesn't run. It raises
`SigningRefusedError`, and the message says why (an OpenAI Agents SDK
`FunctionTool` answers the model with that message). With no identity saved at all,
a program you run yourself at a terminal first asks once whether to make one
now. Only the computer's admin account can let such calls run unsigned (see `vouch unsigned`).

- `vouch.autosign.identity_problem()` returns that text ("no identity is saved:
  run `vouch init`" when there is none), or `None` when an identity was found.
  When looking for the identity fails, a signed call is refused with that
  error in its message, and `identity_problem()` returns "looking for the
  identity failed (...)". The next look comes two seconds later.
- `current_credential()` is `None` after a call that couldn't be signed.


```python
from vouch import AgentIdentity, sign_tools, current_credential

# Your normal tool. It says nothing about Vouch Protocol.
def charge_invoice(invoice_id, amount):
    return f"charged {amount} on {invoice_id}"

# The one line that adds Vouch Protocol: wrap your tools. Every call is now signed in
# Python before it runs. Identity is resolved automatically from the keystore
# that `vouch init` wrote (or from VOUCH_KEY / VOUCH_DID).
agent_tools = sign_tools([charge_invoice])

# When a tool runs, the signed credential is available without any plumbing.
agent_tools[0]("INV-42", 99.0)

# Receiving side. Here the agent is your own, so your saved identity checks it.
credential = current_credential()
ok, passport = AgentIdentity.load().verify(credential)
assert ok
# For another agent's did:key credential, pass both of its public keys:
# verify(credential, public_key=..., mldsa_public_key=...). A did:web agent needs
# neither, because its web document lists both.
```

A verifier accepts each credential once, so a copied credential can't be
replayed. Calling `verify` a second time on the same credential returns
`(False, None)`. To check one again in a demo, pass `replay_store=False` to
`vouch.verify` along with both public keys.

**Frameworks.** `sign_tools` works for plain functions. Through the extras
(`pip install "vouch-protocol[langchain]"` and so on), it also works for CrewAI,
LangChain, LangGraph, AutoGen, AutoGPT, OpenAI, Vertex AI, Google and ADK tools.

Microsoft Agent Framework, Pydantic AI, AWS Strands, LlamaIndex and the Claude
Agent SDK have their own `sign_tools` under `vouch.integrations`. See
`integrations.md` for per-framework one-liners and `autosign()`.

## Python: sign a single credential by hand

Use this when you want to see each step: make an identity, sign one intent,
verify it. An `AgentIdentity` holds the identity and signs with it, so one object does
both.

```python
from vouch import AgentIdentity

agent = AgentIdentity(persist=False)  # a new did:key identity, kept in memory only

# sign takes the intent directly (action, target, resource required).
signed = agent.sign(
    action="submit_claim",
    target="claim:HC-001",
    resource="https://insurance.example.com/claims/HC-001",
)

# verify returns a (is_valid, passport) tuple. The agent knows its own key.
outcome = agent.verify(signed)
is_valid, passport = outcome
assert is_valid
# When it is not valid, outcome.reason says why, for example "this credential
# was already used" on a second check of the same credential.
```

The lower-level way, with `generate_identity` and `Signer`, is in
`python-sdk.md`.

## Python: your first protected MCP server

`docs/lessons/first-protected-mcp-server.md` in the repository builds one (with customer tools) in
about ten minutes, and runs as a Colab notebook beside it. The short version:

1. `pip install "vouch-protocol[mcp]"`. `[mcp]` is an extra that also installs
   the MCP software a server needs. Without it the server stops with
   `No module named 'mcp'`.
2. Make the owner's identity with `AgentIdentity(store=EncryptedFileKeyStore())`
   (`from vouch.keys.store import EncryptedFileKeyStore`), so it is saved.
3. Write the rules with one command:
   `vouch policy init --root <owner DID> --target customers --action read_customer --resource customers`.
4. In the server, `from vouch.guard.mcp import FastMCP` takes the place of the
   MCP SDK's server, and `@mcp.tool(resource="customers/{customer_id}")` says
   what each call acts on.
5. The client signs each call with `owner.sign(action=<tool>, target="customers", resource="customers/42")`
   and sends it in the call's `meta` under `com.vouch-protocol/credential`.
6. `owner.delegate(action=..., target=..., resource="customers/42", to=helper.did)`
   shares a smaller permission. The helper signs with `parent_credential=grant`.

Two things beginners trip on:

- The rules are an allow-list for every caller, roots included. A root says
  whose signature counts. It does not lift the allow-list, and a grant can only
  make a permission smaller.
- The server reads the rules only when it starts. Restart it after a change.

A refusal names its reason: `no credential` (no signature), `no matching rule`
(signed, but the rules do not allow it), `untrusted issuer` (no grant from a
root), `credential does not match request` (signed for another call).

## TypeScript

The same steps in TypeScript.

```bash
npm install @vouch-protocol-official/sdk
```

Save this as `try-vouch.mts` (or as a `.ts` file in a package whose
`package.json` has `"type": "module"`). That's because it uses top-level `await`.

```ts
import { Signer, Verifier, generateIdentity } from '@vouch-protocol-official/sdk';

const keys = await generateIdentity('agent.example.com');
const signer = Signer.fromKeypair(keys);   // takes both keys: Ed25519 and ML-DSA

// sign takes an options object whose required field is `intent`.
const signed = await signer.sign({
    intent: {
        action: 'submit_claim',
        target: 'claim:HC-001',
        resource: 'https://insurance.example.com/claims/HC-001',
    },
});

// verify returns { valid, passport, reason }. The credential carries two
// signatures, so pass both public keys. A did:web or did:webvh issuer whose DID
// document is online needs neither.
// The third value is the clock skew in seconds.
const result = await Verifier.verify(signed, keys.publicKeyJwk, 30, {
    mldsaPublicKey: keys.additionalKeys[0].publicKey,
});
console.assert(result.valid);
```

## Go (sidecar)

The sidecar is a small separate program that holds the key and signs for your
agent over HTTP. Use it when your agent isn't written in Python or TypeScript, or
when you want the key kept out of the agent's process.

**1. Write the policy.** The sidecar reads one policy file, `vouch-policy.json`,
that says what it may sign. Save this next to the binary. The rule lets the
sidecar's own DID sign this one action:

```json
{
  "version": 1,
  "rules": [
    {
      "did": "did:web:agent.example.com",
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
```

With a saved identity (`vouch init`), `vouch policy init --signer --action
submit_claim` writes one for you. `vouch policy check` tells you if a file
is right.

**2. Get the binary and run it.** `VOUCH_KEY=ephemeral` gives it a throwaway key
for this run. It finds `./vouch-policy.json` on its own.

```bash
# Download vouch-sidecar for your platform from a sidecar-v* release
# (https://github.com/vouch-protocol/vouch/releases) and check it against the
# release's SHA256SUMS, or use the container image ghcr.io/vouch-protocol/sidecar.
VOUCH_KEY=ephemeral vouch-sidecar --did did:web:agent.example.com --port 8877
```

From Python, `VOUCH_KEY=ephemeral vouch sidecar --did did:web:agent.example.com --port 8877`
does the same. It also downloads and checks the binary for you the first time.

Once you've run `vouch init`, plain `vouch-sidecar` signs as that saved identity.

**3. Ask it to sign.**

**macOS / Linux**

```bash
curl -X POST http://localhost:8877/sign \
    -H 'content-type: application/json' \
    -d '{
        "intent": {
            "action": "submit_claim",
            "target": "claim:HC-001",
            "resource": "https://insurance.example.com/claims/HC-001"
        }
    }'
```

**Windows (PowerShell)**

```powershell
$body = @{
    intent = @{
        action   = "submit_claim"
        target   = "claim:HC-001"
        resource = "https://insurance.example.com/claims/HC-001"
    }
} | ConvertTo-Json

Invoke-RestMethod -Method Post -Uri "http://localhost:8877/sign" -ContentType "application/json" -Body $body
```

## Hosting a did:web DID Document

A did:web identity is tied to your domain. Verifiers find its key by reading a
small JSON file on your site.

First make the identity with `vouch init --domain your-domain.example.com`. Then
write the DID document for it:

```bash
vouch did-document --out did.json
```

(It lists the post-quantum key too. Add `--no-post-quantum` only when you sign
with Ed25519 alone.)

Publish the file at `https://your-domain.example.com/.well-known/did.json`. Your
domain's HTTPS server (Vercel, Netlify, GitHub Pages, Cloudflare Workers) serves
it, and verifiers fetch it when they need it.

## Other platforms

The same protocol runs on more platforms than Python, TypeScript and Go. They all
share one Rust core, so they work together byte for byte:

```bash
# Browser and Node.js (WebAssembly)
npm install @vouch-protocol-official/core-wasm

# .NET
dotnet add package VouchProtocol.Core
```

Swift (iOS and macOS), JVM (Java and Kotlin) and C/C++ are also available. See
`language-sdks.md` for the full list, what each one covers, and how to add it.

## Next steps

- With Vouch Protocol 5.0.0 or newer, you can also run the notebook lesson: [01-first-guarded-server.ipynb](https://github.com/vouch-protocol/vouch/blob/main/examples/notebooks/01-first-guarded-server.ipynb). It starts a guarded server, signs a call and shares a smaller permission with a second agent.
- Read `language-sdks.md` for every platform and its install command.
- Read `credential-format.md` to understand the wire format.
- Read `delegation.md` to chain credentials across principals.
- Read `revocation.md` to handle key compromise and per-credential retraction.
- Read `post-quantum.md` if your deployment must be PQ-ready.
