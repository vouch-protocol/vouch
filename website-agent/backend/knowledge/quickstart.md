# Quickstart

Make an agent sign every tool call in one line, or sign a single credential by
hand. Both take about five minutes.

## Fastest start, no code

If you just want Vouch working without writing any code:

```bash
# Install on Linux or macOS (on Windows: pip install vouch-protocol)
curl -fsSL https://vouch-protocol.org/install.sh | sh

# Run vouch with no arguments and choose from the menu
vouch
```

The menu covers the two common goals: signing your git commits (a verified badge
on GitHub) and giving an agent its own identity. For a full agent setup with
recommended defaults and no questions, run:

```bash
vouch onboard --quick
```

That writes a working identity, allow-list, verifier, and heartbeat config in one
command. It writes a did.json that lists the Ed25519 key. Add `--post-quantum` to sign with both
proofs: did.json then also lists the post-quantum key (`#key-2`), and the sidecar command it
prints carries `--hybrid`. When you are ready to write code against the SDK, continue below.

## Python: make an agent sign every tool call (one line)

```bash
pip install vouch-protocol
vouch init --yes        # provisions and saves an identity, prints the next line
vouch whoami            # prints its DID, on one line
```

`vouch init` on its own makes a did:key. The DID carries its own public key, so
it needs nothing hosted and anyone can verify what it signs, offline. Running it
again keeps the same identity. `vouch init --domain agent.example.com` makes
did:web:agent.example.com instead: verifiers read its key from the DID document
at https://agent.example.com/.well-known/did.json, and
`vouch did-document --out did.json` writes that file to host.

Which identity is used: with one saved identity, every `vouch` command,
`protect` and the sidecars use it. With several, name the one to use with
`--did` or `VOUCH_DID`. With several and none named, the command refuses and
lists them. A passphrase-locked identity opens with `VOUCH_KEY_PASSPHRASE`
(`VOUCH_KEY_PASSWORD` means the same).

When the identity cannot be used (several saved and none named, locked with no passphrase
set, or damaged), `protect` signs nothing and logs why. `vouch.autosign.identity_problem()`
returns that text ("no identity is saved: run `vouch init`" when there is none), or `None`
when an identity was found, and `current_credential()` is `None` after a call that could not
be signed.

```python
from vouch import protect, verify, current_credential

# Your normal tool. It says nothing about Vouch.
def charge_invoice(invoice_id, amount):
    return f"charged {amount} on {invoice_id}"

# The one line that adds Vouch: wrap your tools. Every call is now signed in
# Python before it runs. Identity is resolved automatically from the keystore
# that `vouch init` wrote (or from VOUCH_PRIVATE_KEY / VOUCH_DID).
agent_tools = protect([charge_invoice])

# When a tool runs, the signed credential is available without any plumbing.
agent_tools[0]("INV-42", 99.0)

# Receiving side: verify in one line. The issuer's key is found from its DID
# (offline for a did:key, from its DID document for a did:web).
ok, passport = verify(current_credential())
assert ok
```

A verifier accepts each credential once, so a copied credential cannot be
replayed. Calling `verify` a second time on the same credential returns
`(False, None)`. To check one again in a demo, pass `replay_store=False`:
`verify(credential, replay_store=False)`.

`protect` works for plain functions and for CrewAI, LangChain, AutoGen, AutoGPT,
Vertex AI, Google, and ADK tools. See `integrations.md` for per-framework
one-liners and `autosign()`.

## Python: sign a single credential by hand

```python
from vouch import generate_identity, Signer, Verifier

keys = generate_identity("agent.example.com")  # returns a KeyPair
signer = Signer(private_key=keys.private_key_jwk, did=keys.did)

# sign takes the intent directly (action, target, resource required).
signed = signer.sign(intent={
    "action": "submit_claim",
    "target": "claim:HC-001",
    "resource": "https://insurance.example.com/claims/HC-001",
})

# verify returns a (is_valid, passport) tuple.
outcome = Verifier.verify(signed, public_key=keys.public_key_jwk)
is_valid, passport = outcome
assert is_valid
# When it is not valid, outcome.reason says why, for example "this credential
# was already used" on a second check of the same credential.
```

## TypeScript

```bash
npm install @vouch-protocol-official/sdk
```

Save this as `try-vouch.mts` (or as a `.ts` file in a package whose
`package.json` has `"type": "module"`), because it uses top-level `await`.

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

```bash
go install github.com/vouch-protocol/vouch/go-sidecar/cmd/vouch-sidecar@latest
vouch-sidecar --did did:web:agent.example.com --port 8877 --dev
```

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

Publish a JSON document at `https://your-domain.example.com/.well-known/did.json`
listing your verification methods. The CLI writes it for the identity you made
with `vouch init --domain your-domain.example.com`:

```bash
vouch did-document --out did.json
```

(`--post-quantum` also lists the post-quantum key. Use it only when you sign
with both proofs, for example with `vouch sidecar --hybrid`.)

Then your domain's HTTPS server (Vercel, Netlify, GitHub Pages,
Cloudflare Workers) serves the file, and verifiers resolve it on demand.

## Other platforms

Beyond Python, TypeScript, and Go, the same protocol is available on more
platforms through one shared Rust core, so they all interop byte for byte:

```bash
# Browser and Node.js (WebAssembly)
npm install @vouch-protocol-official/core-wasm

# .NET
dotnet add package VouchProtocol.Core
```

Swift (iOS and macOS), JVM (Java and Kotlin), and C/C++ are also available. See
`language-sdks.md` for the full list, what each one covers, and how to add it.

## Next steps

- Read `language-sdks.md` for every platform and its install command.
- Read `credential-format.md` to understand the wire format.
- Read `delegation.md` to chain credentials across principals.
- Read `revocation.md` to handle key compromise and per-credential retraction.
- Read `post-quantum.md` if your deployment must be PQ-ready.
