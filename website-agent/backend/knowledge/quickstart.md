# Quickstart

There are two quick ways to start. You can make an agent sign every tool call
with one line of code, or you can sign a single credential by hand. Each takes
about five minutes.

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

Add `--post-quantum` to sign with both proofs. Then did.json also lists the
post-quantum key (`#key-2`), and the policy it writes sets `signing.hybrid`.

When you're ready to write code against the SDK, carry on below.

## Python: make an agent sign every tool call (one line)

```bash
pip install vouch-protocol
vouch init --yes        # provisions and saves an identity, prints the next line
vouch whoami            # prints its DID, on one line
```

**What `vouch init` makes.** On its own, it makes a did:key. The DID carries its
own public key, so it needs nothing hosted and anyone can verify what it signs,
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

(new in 4.5.0: `trusted_root=`; on 4.4.1 use `trusted_roots=`)

```python
from vouch import sign_tools, verify, current_credential

# Your normal tool. It says nothing about Vouch Protocol.
def charge_invoice(invoice_id, amount):
    return f"charged {amount} on {invoice_id}"

# The one line that adds Vouch Protocol: wrap your tools. Every call is now signed in
# Python before it runs. Identity is resolved automatically from the keystore
# that `vouch init` wrote (or from VOUCH_KEY / VOUCH_DID).
agent_tools = sign_tools([charge_invoice])

# When a tool runs, the signed credential is available without any plumbing.
agent_tools[0]("INV-42", 99.0)

# Receiving side: verify in one line. Name the issuers you trust: a did:key
# is accepted once it is listed (or its key is passed), and a did:web is read
# from its DID document. Here the agent is your own.
credential = current_credential()
ok, passport = verify(credential, trusted_root=[credential["issuer"]])
assert ok
```

A verifier accepts each credential once, so a copied credential can't be
replayed. Calling `verify` a second time on the same credential returns
`(False, None)`. To check one again in a demo, pass `replay_store=False`:
`verify(credential, replay_store=False)`.

**Frameworks.** `sign_tools` works for plain functions. Through the extras
(`pip install "vouch-protocol[langchain]"` and so on), it also works for CrewAI,
LangChain, LangGraph, AutoGen, AutoGPT, OpenAI, Vertex AI, Google and ADK tools.

Microsoft Agent Framework, Pydantic AI, AWS Strands, LlamaIndex and the Claude
Agent SDK have their own `sign_tools` under `vouch.integrations`. See
`integrations.md` for per-framework one-liners and `autosign()`.

## Python: sign a single credential by hand

Use this when you want to see each step: make an identity, sign one intent,
verify it. An `Agent` holds the identity and signs with it, so one object does
both.

```python
from vouch import Agent

agent = Agent(persist=False)  # a new did:key identity, kept in memory only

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
2. Make the owner's identity with `Agent(store=EncryptedFileKeyStore())`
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
const signer = new Signer({ privateKey: keys.privateKeyJwk, did: keys.did! });

// sign takes an options object whose required field is `intent`.
const signed = await signer.sign({
    intent: {
        action: 'submit_claim',
        target: 'claim:HC-001',
        resource: 'https://insurance.example.com/claims/HC-001',
    },
});

// verify returns { isValid, passport, error }. Pass the issuer's key, or leave
// it out to find it from a did:key, did:web or did:webvh issuer.
const result = await Verifier.verify(signed, keys.publicKeyJwk);
console.assert(result.isValid);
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

(`--post-quantum` also lists the post-quantum key. Use it only when you sign with
both proofs, for example when the sidecar's policy sets `signing.hybrid`.)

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

- With Vouch Protocol 4.5.0 or newer, you can also run the notebook lesson: [01-first-guarded-server.ipynb](https://github.com/vouch-protocol/vouch/blob/main/examples/notebooks/01-first-guarded-server.ipynb). It starts a guarded server, signs a call and shares a smaller permission with a second agent.
- Read `language-sdks.md` for every platform and its install command.
- Read `credential-format.md` to understand the wire format.
- Read `delegation.md` to chain credentials across principals.
- Read `revocation.md` to handle key compromise and per-credential retraction.
- Read `post-quantum.md` if your deployment must be PQ-ready.
