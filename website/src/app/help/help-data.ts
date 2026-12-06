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
      'Install Vouch Protocol in your language, then sign and check your first credential on your own laptop. No domain and no hosting. Each quickstart ends with the small change that takes it to production.',
    articles: [
      {
        id: 'quickstart-python',
        title: 'Python quickstart',
        summary:
          'From pip install to signing and checking a credential, all on your own machine, in about five minutes.',
        body: `
## Install

\`\`\`bash
# Linux and macOS: one line (on Windows, use pip below)
curl -fsSL https://vouch-protocol.org/install.sh | sh

# Or with pip on any platform
pip install vouch-protocol
\`\`\`

The post-quantum profile (an \`eddsa-jcs-2022\` proof plus an \`mldsa44-jcs-2024\` proof on the same credential) is bundled by default; nothing else to install.

The package carries the Vouch Protocol Rust core as a built-in extension, so the verifier, the signer and the delegation checks give the same answers as every other SDK. pip picks the ready-made wheel for your platform, one wheel for Python 3.9 and later, so no compiler is needed. On a platform without a ready-made wheel, pip builds it from source, which needs a Rust toolchain (https://rustup.rs). The same goes for an editable install from a checkout, \`pip install -e ".[dev]"\`.

Not ready to write code yet? Run \`vouch\` with no arguments for a short menu (sign your git commits, or create an agent identity), or run \`vouch onboard --quick\` to generate a full agent setup with recommended defaults in one command. Add \`--post-quantum\` to sign with both proofs: the \`did.json\` it writes then lists the post-quantum key (\`#key-2\`) and the \`vouch-policy.json\` it writes sets \`signing.hybrid\`.

## Step 1 - Sign and verify locally

Start in your dev env. No domain, no hosting, no internet. Everything runs in your own Python process:

\`\`\`python
from vouch.keys import generate_identity
from vouch.signer import Signer
from vouch.verifier import Verifier

# Generate an in-memory identity. The "domain" string is just a label
# inside the DID; nothing is published anywhere yet.
identity = generate_identity(domain="localhost")

signer = Signer(
    private_key=identity.private_key_jwk,
    did=identity.did,
)

# sign takes the intent directly (action, target, resource required).
signed = signer.sign(
    intent={
        "action": "submit_claim",
        "target": "claim:HC-001",
        "resource": "https://insurance.example.com/claims/HC-001",
    },
    valid_seconds=300,
)

# Pass the public key for this local check. In production the verifier
# finds the key in the issuer's DID document instead.
ok, passport = Verifier.verify(signed, public_key=identity.public_key_jwk)
assert ok
print("verified intent:", passport.intent)
\`\`\`

That round-trip is the entire credential layer: keypair, a W3C Verifiable Credential with a Data Integrity proof (\`eddsa-jcs-2022\`), and verification, all in your own process. No webserver, no public DNS, no .well-known path.

A verifier never says "valid" without checking the proof. If it has no key and cannot find one, the answer is \`False\`. The result also carries the reason: \`outcome = Verifier.verify(signed)\`, then \`outcome.reason\` (here, "no key to check the signature with").

A verifier accepts each credential once, so a copied credential cannot be replayed. Running \`Verifier.verify\` on the same credential a second time returns \`(False, None)\` with the reason "this credential was already used". To check one credential again in a demo, pass \`replay_store=False\`.

For the post-quantum profile, call \`signer.sign_hybrid(...)\` instead of \`sign\`. The \`pqcrypto\` library it needs is already bundled with \`vouch-protocol\`, so there is nothing else to install. The credential carries two proofs, so the verifier also needs the ML-DSA-44 key. For a local check, pass it along with the Ed25519 key:

\`\`\`python
signed = signer.sign_hybrid(
    action="submit_claim",
    target="claim:HC-001",
    resource="https://insurance.example.com/claims/HC-001",
)
ok, passport = Verifier.verify(
    signed,
    public_key=identity.public_key_jwk,
    mldsa44_public_key=signer.public_key_mldsa44(),
)
\`\`\`

In production, a did:web DID lists the ML-DSA-44 key in its DID Document (\`vouch did-document --post-quantum\` writes that version), and the verifier finds it there.

## Step 2 - When you are ready to publish

The local trial used an in-memory keypair under a label. For production, make a saved identity on a domain you control and sign with that one. Use the CLI, because the key you sign with must be the key your DID Document lists:

\`\`\`bash
vouch init --domain agent.example.com
vouch did-document --out did.json
\`\`\`

The first command saves the identity in your keystore (\`~/.vouch/keys\`) and names the address its DID Document must be served from. The second writes that DID Document, ready to publish at \`https://agent.example.com/.well-known/did.json\`. Publish it there so any verifier on the internet can resolve it.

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

A verifier then stops needing your key, because it finds it in the published DID Document:

\`\`\`python
from vouch.verifier import Verifier

# Production: the verifier finds the key in https://agent.example.com/.well-known/did.json.
ok, passport = Verifier.verify(signed)
\`\`\`

If you have saved more than one identity, set \`VOUCH_DID\` to the one to sign with. Without \`--domain\`, \`vouch init\` makes a \`did:key\` instead. A did:key carries its own public key, so it needs nothing hosted and anyone can verify what it signs, offline.

## What you have now

- A signed-and-verified credential running entirely in a Python REPL
- A modern VC + Data Integrity form, ready for the wire
- A clear two-line upgrade path when you decide to expose the agent to the public internet

Next: try [signing with the post-quantum profile](#hybrid-pq) or [adding a delegation chain](#delegation-chains).

## Installing only what you use {#install-extras}

\`pip install vouch-protocol\` gives you signing, verifying, delegation, revocation, the guard engine and the heartbeat runtime. Everything else is an extra, so you install only what you use:

\`\`\`bash
pip install "vouch-protocol[fastapi]"
pip install "vouch-protocol[langchain,mcp]"
\`\`\`

Each profile, server, guard adapter and framework integration has an extra of the same name:

| Group | Extras |
|---|---|
| Profiles | \`robotics\`, \`pacing\`, \`budgets\`, \`reasoning\`, \`reputation\`, \`media\`, \`transport\` |
| Guard adapters | \`mcp\`, \`fastapi\`, \`hasura\` |
| Servers | \`mcp-signer\`, \`validator\`, \`media-server\` |
| Policy and operations | \`yaml\` (policy files written in YAML), \`redis\` (a replay store shared between replicas), \`metrics\`, \`tracing\` (OpenTelemetry spans), \`spiffe\` (the SPIFFE bridge) |
| Frameworks | \`langchain\`, \`langgraph\`, \`crewai\`, \`autogen\`, \`openai\`, \`agent-framework\`, \`pydantic-ai\`, \`strands\`, \`llama-index\`, \`claude-agent-sdk\`, \`a2a\`, \`goose\`, \`mlflow\`, \`safetensors\`, \`n8n\`, \`adk\`, \`vertex\`, \`streamlit\` |
| Cloud keys | \`aws\`, \`gcp\` |
| Everything | \`all\` |

The profiles live under \`vouch.profiles\`, the servers under \`vouch.servers\`, the guard adapters under \`vouch.guard\` and the frameworks under \`vouch.integrations\`. \`import vouch\` itself loads none of them, so it stays small and fast. The names you can import straight from \`vouch\` are the ones most programs need: \`Agent\`, \`Signer\`, \`Verifier\`, \`sign\`, \`verify\`, \`sign_tools\`, \`delegate\`, \`grant_chain\`, \`Guard\`, \`Call\`, \`Decision\`, \`Policy\`, \`load_policy\`, \`StatusList\`, \`RevocationRegistry\`, \`HeartbeatSession\`, \`AuditTrail\` and a few more. Anything else is imported from its module, for example \`from vouch.crypto import jcs\`.

The framework packages that used to be installed on their own are extras of the same names. The MCP signer is \`pip install vouch-mcp-signer\`, the same as \`pip install "vouch-protocol[mcp-signer]"\`.

Some extras need a newer Python than the core package: \`tracing\`, \`spiffe\`, \`strands\` and \`claude-agent-sdk\` need 3.10 or later, and \`agent-framework\`, \`pydantic-ai\` and \`llama-index\` need 3.11 or later. On an older Python the extra installs nothing.

## Raspberry Pi {#raspberry-pi}

There are ready-made wheels for both kinds of Raspberry Pi OS, so a Pi needs no compiler:

- **64-bit Raspberry Pi OS** (Pi 3, 4, 5 or Zero 2 W): pip picks the Linux aarch64 wheel.
- **32-bit Raspberry Pi OS** (Pi 2, 3, 4, 5 or Zero 2 W): pip picks the Linux armv7 wheel. Raspberry Pi OS already points pip at piwheels, which has 32-bit builds of the packages Vouch Protocol depends on.

Raspberry Pi OS wants Python packages in a virtual environment. Upgrade pip inside it first, so it knows the newest wheel names:

\`\`\`bash
python3 -m venv ~/vouch-env
~/vouch-env/bin/pip install --upgrade pip
~/vouch-env/bin/pip install vouch-protocol
\`\`\`

The original Pi Zero, Pi Zero W and Pi 1 use an older ARMv6 chip and have no ready-made wheel. The Raspberry Pi Pico is a microcontroller, so it does not run Python packages, but it can run the Rust core directly: see Microcontrollers.
`,
      },
      {
        id: 'quickstart-typescript',
        title: 'TypeScript quickstart',
        summary:
          'Same flow in Node. No domain, no hosting; cross-verifies with Python-signed credentials.',
        body: `
## Install

\`\`\`bash
npm install @vouch-protocol-official/sdk
\`\`\`

## Step 1 - Sign and verify locally

Start in Node. No webserver, no domain, no internet. Save as \`try-vouch.ts\` and run with \`tsx try-vouch.ts\` (or compile and run with \`node\`):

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
  console.log('signed proof value:', signed.proof.proofValue);

  // Pass the public key for this local check. In production the verifier
  // finds the key in the issuer's DID document instead.
  const result = await Verifier.verify(signed, identity.publicKeyJwk);
  console.log('valid:', result.isValid, 'error:', result.error);
}

main().catch(console.error);
\`\`\`

That round-trip is the entire credential layer: keypair, signed credential with a Data Integrity proof (\`eddsa-jcs-2022\`), and verification, all in one Node process.

## Step 2 - When you are ready to publish

The local trial used \`did:web:localhost\` and an in-memory keypair. To take an agent to production:

1. Pass your real domain to \`generateIdentity\` (or generate once with the Python CLI and import the JWK).
2. Publish the DID Document at \`https://your-domain/.well-known/did.json\`.

Then stop passing the key:

\`\`\`ts
const result = await Verifier.verify(signed);   // finds the did:web key over HTTPS
\`\`\`

## Cross-language interop

A credential signed in Python verifies byte-identically in TypeScript and vice versa, thanks to RFC 8785 JCS canonicalization. The SDK also runs its rules (verifying, signing, delegation and grant chains, authority state and session vouchers) on the Vouch Protocol Rust core, the same code every other SDK calls, so it gives the same answer and the same refusal reason as Python. The core comes as \`@vouch-protocol-official/core-wasm\`, which npm installs with the SDK. The test vectors at [test-vectors/](https://github.com/vouch-protocol/vouch/tree/main/test-vectors) exercise this.

## Browser vs Node

The TypeScript SDK works in both. In Node, the example above runs as-is: the core loads itself the first time you use the SDK. In a browser or an edge runtime, load the core once before anything else. Serve \`vouch_core_wasm_bg.wasm\` from \`@vouch-protocol-official/core-wasm\` with your app and pass its bytes to \`initCore\`:

\`\`\`ts
import { initCore } from '@vouch-protocol-official/sdk';

const bytes = await (await fetch('/vouch_core_wasm_bg.wasm')).arrayBuffer();
initCore(bytes);
\`\`\`

In the browser, key storage falls back to IndexedDB (with optional WebAuthn-gated unlock) rather than a platform key store; the sign/verify APIs are otherwise identical.

## Trusted roots and session vouchers

When you pass \`trustedRoots\`, a credential from an issuer outside them needs a delegation chain back to a root, and one without a chain is refused with \`delegation_chain_required\`. A host that applies its own chain rule can pass \`chainRequiredOutsideRoots: false\`.

To check a SessionVoucher from a heartbeat validator, use \`verifySessionVoucher(voucher, validators, { threshold })\`, then \`evaluateTrust(voucher, threshold)\` for its decayed trust. The guard runs both for every tier that asks for a session.
`,
      },
      {
        id: 'quickstart-go',
        title: 'Go and sidecar quickstart',
        summary:
          'Run the signing daemon on your laptop. Sign credentials from any language over localhost HTTP.',
        body: `
## Step 1 - Build and run on localhost

Build the binary from source:

\`\`\`bash
git clone https://github.com/vouch-protocol/vouch
cd vouch/go-sidecar
bash build-native.sh
go build ./cmd/vouch-sidecar
\`\`\`

Building needs Rust, Go and a C compiler, because the sidecar runs its rules on the Rust core. Or skip the build: download the binary for your platform from a \`sidecar-v*\` release at https://github.com/vouch-protocol/vouch/releases and check it against the release's \`SHA256SUMS\`, or use the container image \`ghcr.io/vouch-protocol/sidecar\`.

The sidecar reads one policy file, \`vouch-policy.json\`, that says what it may sign. Save this next to the binary. The rule lets the sidecar's own DID sign this one action:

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

(\`vouch policy init\` writes a starter file you can edit, and \`vouch policy check\` tells you if a file is right.)

Run it locally with a placeholder DID. The sidecar binds to localhost only by default, so no inbound firewall change is needed, and \`VOUCH_KEY=ephemeral\` (or \`--key ephemeral\`) gives it a throwaway key for this run. It finds \`./vouch-policy.json\` on its own. Once you have run \`vouch init\`, plain \`vouch-sidecar\` signs as that saved identity:

\`\`\`bash
VOUCH_KEY=ephemeral ./vouch-sidecar --did did:web:localhost --port 8877
\`\`\`

\`\`\`powershell
.\\vouch-sidecar.exe --did did:web:localhost --port 8877 --key ephemeral
\`\`\`

Optional flags:

- \`--policy\` - the policy file, when it is not \`./vouch-policy.json\` (or set \`VOUCH_POLICY\`)
- \`--key\` - where the signing key is, in place of the saved identity: a key file, \`keyring:<did>\`, \`kms:aws:<key>\`, \`kms:gcp:<key version>\`, or \`ephemeral\`
- \`--verbose\` - detailed startup logs

How long a credential lasts (\`signing.defaultValidity\`, 5m, and \`signing.maxValidity\`, 1h), the post-quantum profile (\`signing.hybrid\`) and browser consent (\`signing.consent\`) are set in the policy file's \`signing\` section. The caller picks a lifetime between the two by sending \`validSeconds\`, a whole number of seconds above zero.

## Step 2 - Sign a credential over localhost

Any language can sign by POSTing to the sidecar on \`127.0.0.1\`:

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

The response is the full signed Verifiable Credential. Pipe it into your Python or TypeScript verifier, passing the sidecar's public key (from \`GET http://localhost:8877/pubkey\` or \`/.well-known/did.json\`) as \`public_key=\` in Python or the second argument of \`Verifier.verify\` in TypeScript, to close the loop.

## Step 3 - When you are ready to publish

Three things change when you graduate to production:

1. Replace \`did:web:localhost\` with the DID anchored at your real domain (in the policy rule too).
2. Run the sidecar on your service network (not localhost) and front it with mTLS or your platform's internal-call auth.
3. Verifiers stop passing the key and resolve the DID over HTTPS instead.

The signing code in your agent does not change. Only the URL the sidecar exposes and the DID string change.

## Why a sidecar?

The Identity Sidecar pattern keeps the private signing key out of the LLM's process. The LLM emits a tool-call object; the orchestration layer (your Python or TypeScript code) asks the sidecar to sign on the agent's behalf; the sidecar returns a credential bound to the action.

This makes prompt-injection key-exfiltration impossible: even if the LLM is jailbroken to leak its context, the key is not in that context. The local-dev sidecar gives you the exact same isolation boundary on your laptop that you will have in production.
`,
      },
      {
        id: 'other-languages',
        title: 'Swift, JVM, .NET, C and the browser',
        summary:
          'The same Rust core, called from Swift, Java and Kotlin, C#, C and C++, and WebAssembly, and built for microcontrollers.',
        body: `
Every Vouch Protocol SDK runs the same Rust core. Python, TypeScript and Go use it for every rule. The SDKs below wrap it for other platforms, so a credential checked here gets the same answer as anywhere else.

Pick your platform below. Each one installs a package, then turns JSON into its canonical form and checks a signature. Canonical form means the JSON is written the same way every time, so the same data always gives the same bytes to sign.

## Swift (iOS and macOS) {#quickstart-swift}

### Install

VouchCore ships through Swift Package Manager from its own repository, \`vouch-protocol/vouch-swift\` (SwiftPM resolves a package from the repository root). The native code is a prebuilt XCFramework hosted on the \`swift-v4.3.0\` release, so you do not need a Mac toolchain to build the Rust core yourself.

In Xcode use File then Add Package Dependencies and paste \`https://github.com/vouch-protocol/vouch-swift.git\`, or add it to your \`Package.swift\`:

\`\`\`swift
.package(url: "https://github.com/vouch-protocol/vouch-swift", from: "0.1.0"),
// then depend on the product:
.product(name: "VouchCore", package: "vouch-swift"),
\`\`\`

Supports iOS 13+ and macOS 12+.

VouchCore is listed on the [Swift Package Index](https://swiftpackageindex.com/vouch-protocol/vouch-swift), where you can browse the generated documentation and the platform compatibility matrix.

### Canonicalize and verify

Everything runs on device. The \`Vouch\` facade gathers the lower-level UniFFI functions behind a discoverable surface:

\`\`\`swift
import VouchCore

// RFC 8785 (JCS) canonicalization. Byte-identical to every other Vouch Protocol SDK.
let canon = try Vouch.canonicalize(#"{"b":1,"a":2}"#)   // {"a":2,"b":1}

// Verify a Data Integrity proof (eddsa-jcs-2022) on a signed credential.
let ok = try Vouch.verifyProof(signedCredentialJson, publicKey: publicKey)

// Proof plus validity window in one call.
let result = try Vouch.verify(signedCredentialJson, publicKey: publicKey, now: "2026-04-26T10:02:00Z")
\`\`\`

\`Vouch.generateEd25519()\` returns a key pair and \`Vouch.sign(...)\` attaches the proof. VouchCore is a thin layer over the canonical Rust core via UniFFI, so a credential verified on iOS matches the exact bytes from every other SDK.

## Java and Kotlin {#quickstart-jvm}

### Install

You build the JVM package from source. Clone the repository and build it once (this needs Rust and a JDK):

\`\`\`bash
git clone https://github.com/vouch-protocol/vouch
cd vouch/sdks/jvm
./build-native.sh              # builds the native core and refreshes the Kotlin binding
./gradlew publishToMavenLocal  # puts the jar in your local Maven repository
\`\`\`

Then add it to your project from the local repository:

\`\`\`kotlin
// build.gradle.kts
repositories { mavenLocal(); mavenCentral() }
dependencies { implementation("io.github.vouch-protocol:vouch-core:4.2.0") }
\`\`\`

The host native library is bundled inside the jar, so it loads with no extra setup.

### Java

The \`Vouch\` class is a thin JNA layer over the core's C ABI. Binary values are base64 strings; credentials and proofs are JSON strings:

\`\`\`java
import com.vouchprotocol.core.Vouch;

String canon = Vouch.canonicalize("{\\"b\\":1,\\"a\\":2}");   // {"a":2,"b":1}
String kp = Vouch.generateEd25519();                       // {seed_b64, public_b64, multikey, did_key}
String signed = Vouch.sign(credentialJson, seedB64, didKey + "#key-1", "2026-04-26T10:00:00Z");
boolean ok = Vouch.verifyProof(signed, publicB64);
\`\`\`

### Kotlin

Kotlin can call the same Java class, or use the generated UniFFI binding bundled in the module, which takes native \`ByteArray\` keys instead of base64. Both delegate to the canonical Rust core, so the JVM verifies with the exact same bytes as every other SDK.

## .NET {#quickstart-dotnet}

### Install

\`\`\`bash
dotnet add package VouchProtocol.Core
\`\`\`

### Canonicalize, sign, verify

The static \`Vouch\` class is a P/Invoke wrapper over the canonical Rust core. Binary values are base64 strings; credentials and proofs are JSON strings:

\`\`\`csharp
using VouchProtocol.Core;

string canon = Vouch.Canonicalize("{\\"b\\":1,\\"a\\":2}");   // {"a":2,"b":1}
string kp = Vouch.GenerateEd25519();
string signed = Vouch.Sign(credentialJson, seedB64, didKey + "#key-1", "2026-04-26T10:00:00Z");
bool ok = Vouch.VerifyProof(signed, publicB64);
\`\`\`

On error the core returns null and the wrapper throws a \`VouchException\`; the native string is freed for you. .NET verifies with the exact same bytes as every other SDK.

\`VouchAgent.Verify\` decides on the Rust core. It accepts the agent's own credentials and those of issuers it trusts: name them with \`agent.Trust(did, publicKey)\` (\`trust\` on the JVM, \`trust(did:publicKey:)\` in Swift, \`Agent::trust\` in C++). A did:key is accepted only once named there, and a short-lived credential is accepted once.

## C and C++ {#quickstart-c}

### What you get

These are the C bindings shipped with the core, not a reimplementation. The canonical Rust core exposes a plain C ABI through a cbindgen header. The package gives you \`include/vouch_core.h\`, a prebuilt \`lib/libvouch_core_uniffi.so\`, an \`examples/example.c\` with a \`Makefile\`, and a \`CMakeLists.txt\`. Anything that can call C links against it, including C++ and .NET P/Invoke.

### Build

\`\`\`bash
make run     # compiles example.c against ../lib and runs it
# flags: -I../include  -L../lib -lvouch_core_uniffi
\`\`\`

### Canonicalize and verify in C

Every value crossing the ABI is a NUL-terminated UTF-8 string: JSON for credentials and proofs, base64 for binary. Returned strings are heap allocated and must be freed with \`vouch_string_free\`. On error a function returns NULL and writes a message into \`err_out\`:

\`\`\`c
#include "vouch_core.h"

char *err = NULL;
char *canon = vouch_canonicalize("{\\"b\\":1,\\"a\\":2}", &err);   // {"a":2,"b":1}
vouch_string_free(canon);

char *res = vouch_verify_proof(signed_credential_json, public_key_b64, &err);  // "true"/"false"
if (res) vouch_string_free(res); else vouch_string_free(err);
\`\`\`

The header also exposes \`vouch_sign\`, \`vouch_verify\`, delegation, dual-proof ML-DSA-44 verify, and BitstringStatusList revocation. A credential verified from C matches the exact bytes of every other SDK.

## Browser and Node (WebAssembly) {#quickstart-wasm}

### Install

\`\`\`bash
npm install @vouch-protocol-official/core-wasm
\`\`\`

This is the canonical Rust core compiled to WebAssembly. Binary values are base64 strings; credentials and proofs are JSON strings.

### Browser

\`\`\`js
import init, * as core from '@vouch-protocol-official/core-wasm';
await init(); // fetches the .wasm next to the module

core.canonicalize('{"b":1,"a":2}');   // {"a":2,"b":1}
const kp = JSON.parse(core.generateEd25519());
const signed = core.sign(JSON.stringify(myCredential), kp.seed_b64, kp.did_key + '#key-1', '2026-04-26T10:00:00Z');
const ok = core.verifyProof(signed, kp.public_b64);   // true
\`\`\`

### Node.js (ESM)

There is no fetch in Node, so pass the wasm bytes to \`init\`. Key generation and ML-DSA signing also need a CSPRNG; under Node ESM make Web Crypto global first (verification does not need it):

\`\`\`js
import init, * as core from '@vouch-protocol-official/core-wasm';
import { readFileSync } from 'fs';
import { createRequire } from 'module';
import { webcrypto } from 'node:crypto';
if (!globalThis.crypto) globalThis.crypto = webcrypto;
const require = createRequire(import.meta.url);
const wasmPath = require.resolve('@vouch-protocol-official/core-wasm/vouch_core_wasm_bg.wasm');
await init({ module_or_path: readFileSync(wasmPath) });
\`\`\`

Save it as an \`.mjs\` file, or as a \`.js\` file in a package with \`"type": "module"\`, because it uses top-level \`await\` and \`import\`.

With Next.js App Router, call \`init()\` in a client component before using the API. The WASM build verifies with the exact same bytes as every other SDK.

## Microcontrollers (Raspberry Pi Pico, ESP32-C3) {#microcontrollers}

The Rust core also builds without the standard library, so a chip with no operating system can check a credential before it acts. It needs a heap and nothing else.

\`\`\`toml
[dependencies]
vouch-core = { version = "4", default-features = false, features = ["alloc"] }
\`\`\`

\`\`\`bash
rustup target add thumbv6m-none-eabi riscv32imc-unknown-none-elf
cargo build --release --manifest-path core/vouch-core/Cargo.toml --no-default-features --features alloc --target thumbv6m-none-eabi
\`\`\`

It verifies credentials, checks grants and checks robot commands. You pass in the time as an ISO 8601 string. Read JSON with \`vouch_core::nesting::parse\`, which refuses anything nested more than 32 levels deep. Give the main stack about 48 KiB.

Randomness, the system clock, reading gzip status lists and transcendental math stay in the default build and return an error on a board. Writing a status list works on a board too. The [microcontroller guide](https://github.com/vouch-protocol/vouch/blob/main/docs/microcontrollers.md) has the full list, the measured stack and flash sizes, and a small example that links for both chips.
`,
      },
    ],
  },
  {
    id: 'identity-and-signing',
    title: 'Identity and keys',
    description:
      'Give an agent a name of its own, keep its keys safe, add a post-quantum key, use one identity across your devices, and back identities with a root a verifier already trusts.',
    articles: [
      {
        id: 'did-management',
        title: 'DIDs and keys',
        summary:
          'did:web, did:key and did:webvh, where keys live, how to rotate.',
        body: `
## did:web, did:key and did:webvh

**did:web** resolves over HTTPS to a DID Document at \`https://{domain}/.well-known/did.json\` (or a path-based variant). Good for production agents owned by an organization; the domain anchors trust.

**did:key** contains the public key inside the identifier itself. Self-resolving, no infrastructure. Good for ephemeral or fully decentralized agents.

**did:webvh** is did:web plus a verifiable history of key changes: the domain serves a signed log instead of one file. Good when verifiers should be able to see how an issuer's keys changed over time. See [Issuing as a did:webvh DID](/help/#issue-did-webvh) and [Verifying a did:webvh Issuer](/help/#verify-did-webvh).

All three are well-established DID methods. Vouch Protocol supports them natively.

## How a proof names its key

Every proof names the key that signed it in \`verificationMethod\`.

- **did:key** credentials name their key the way the did:key method does: the key value is the fragment, so \`did:key:z6Mk...\` signs as \`did:key:z6Mk...#z6Mk...\`. Verifiers also accept \`#key-1\`, the name credentials signed before 4.3.0 used. Any other name for a did:key's Ed25519 proof is refused.
- **did:web** and **did:webvh** name the \`#key-1\` entry of their DID document.
- Post-quantum proofs name \`#key-2\` (ML-DSA-44) and \`#key-3\` (SLH-DSA), for every DID method.

Key files keep their format; only the name in the proof follows these rules.

Proofs also carry the document's \`@context\`, as eddsa-jcs-2022 describes. The signer copies the credential's \`@context\` into each proof. Proofs signed before 4.3.0 have no copy and keep verifying.

## Key storage

\`vouch init\` saves the identity as a file in \`~/.vouch/keys\`, locked with a passphrase when you give one. The \`vouch\` commands, \`vouch.sign_tools\`, and the sidecar all read that folder. In Python, \`Agent()\` keeps a new identity in memory unless a store is set; \`agent.save()\` writes it to the same \`~/.vouch/keys\` folder, so the CLI and the sidecars find it, and \`agent.save(password=...)\` locks it. For server deployments, use the cloud key helpers at \`vouch/keys/kms.py\`:

- AWS KMS (via boto3)
- Google Cloud KMS (via google-cloud-kms)
- Local identity file, locked with a passphrase

Azure Key Vault does not offer Ed25519 keys, so it cannot sign these credentials. See [Connecting Your KMS](/help/#kms-integration).

## Which identity is used

With one saved identity, every \`vouch\` command, \`vouch.sign_tools\` and the sidecar use it. With several, name the one to use with \`--did\` or \`VOUCH_DID\`. With several and none named, the command refuses and lists them. A passphrase-locked identity opens with \`VOUCH_KEY_PASSPHRASE\`.

## Pointing a service at a key: VOUCH_KEY

\`VOUCH_KEY\` is the one environment variable that names a signing key. Use it when a service should sign with something other than the keystore folder. It takes one of these forms:

- a path to a key file
- \`keyring:<did>\`, an entry in the operating system's keyring (service \`vouch-protocol\`, account the DID)
- \`kms:aws:<key>\` or \`kms:gcp:<key version>\`, a key held in a cloud KMS
- the key itself, written inline: a private Multikey, a private JWK, or the text of a key file
- \`ephemeral\` or \`ephemeral:<domain>\`, a throwaway key for this run (it is only ever used when you ask for it, never as a silent fallback)

With \`VOUCH_KEY\` unset, the keystore folder (\`$VOUCH_DIR/keys\`, which is \`~/.vouch/keys\` unless you set \`VOUCH_DIR\`) is used. \`VOUCH_DID\` names which identity. \`vouch init --env\` prints \`export VOUCH_DID=...\` and \`export VOUCH_KEY=...\` lines for the identity you saved.

There is one key file format: JSON with an \`id\` and a \`verificationMethod\` list of W3C Multikey entries (each with a \`secretKeyMultibase\`). If you hold an older key (a JWK, an identity file, a keystore identity, or a key kept in the keyring by an earlier release), convert it once:

\`\`\`bash
vouch keys convert old-key.jwk --did did:web:agent.example.com --out agent-key.json
vouch keys convert --from-keystore did:web:agent.example.com --to-keyring
\`\`\`

The old key is left where it was. Delete it once the new file works.

When the identity cannot be used (several saved and none named, locked with no passphrase set, or damaged), \`vouch.sign_tools\` signs nothing and logs why. \`vouch.autosign.identity_problem()\` returns that text ("no identity is saved: run \`vouch init\`" when there is none), or \`None\` when an identity was found, and \`current_credential()\` is \`None\` after a call that could not be signed.

## Key rotation

How you rotate depends on where the key lives.

With a cloud key (AWS KMS or Google Cloud KMS), the sidecar reads the key once, when it starts. Publish the new public key in your DID document, then point the alias at the new key (or name the new key version) and restart the sidecar.

With local keys, \`RotatingKeyProvider\` cycles through the keys you give it:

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

It moves to the next key every \`rotation_interval_hours\` (24 by default), and starts again from the first after the last. A key that sets both \`valid_from\` and \`valid_until\` is used whenever the current time falls inside that window. Whichever key is active signs as \`<did>#key-1\`, so the DID document's \`#key-1\` entry must hold the public key of the key that is signing. The \`key_id\` values are labels for your own records and for the \`on_rotation\` callback, and they do not appear in the credential.

Removing a key takes up to five minutes to reach every verifier. The guards (the FastAPI \`RouteGuard\`, the Hasura webhook, the MCP guard and the others) keep each did:web DID document they fetch for 300 seconds, so a key you take out of your DID document can still be accepted for up to five minutes by a guard that fetched the document just before. For a key that leaked, remove it from the DID document and also revoke the credentials it signed, or restart the guards to drop what they kept.
`,
      },
      {
        id: 'issue-did-webvh',
        title: 'did:webvh: issue and verify',
        summary:
          'Make a did:webvh identity, host its log, sign with it, and check its credentials from Python, TypeScript and Go.',
        body: `
## What you get

A did:webvh DID is yours as long as you hold its key. It lives on your domain as one file, a log called \`did.jsonl\`, and that log starts with the key you make here. Credentials you sign are checked against the key the log lists.

## From the command line

\`\`\`bash
vouch init --webvh example.com
vouch did-log --out did.jsonl
\`\`\`

\`vouch init --webvh\` makes a new key and a did:webvh DID for it, and saves both the same way \`vouch init\` does. It prints the DID and the address the log must be served from, here \`https://example.com/.well-known/did.jsonl\`. \`vouch did-log\` writes that log. Upload \`did.jsonl\` to the address, and \`vouch sign\` signs as your new DID (add \`--did\` when you keep more than one identity).

The domain can carry a port or a path:

- \`vouch init --webvh example.com:8443/agents\` serves the log from \`https://example.com:8443/agents/did.jsonl\`. Its DID is \`did:webvh:QmYinDC2yVSPhH5TJgEJBmn4eH1tMaMHjBZGvifxUV3Xjr:example.com%3A8443:agents\`: the port is written \`%3A\` inside the DID. The \`Qm...\` part is different for every key.
- \`vouch init --webvh example.com/agents/billing\` serves it from \`https://example.com/agents/billing/did.jsonl\`. Its DID is \`did:webvh:QmbYhi9bksfi2ynH7B4jSnT8YC9mj1RnHNcPPAwTMY4qDV:example.com:agents:billing\`. A path is handy on a shared host or a project site.

Use the exact DID, as printed, wherever a command asks for one (\`--did\`, \`vouch trust\`).

The domain follows the did:webvh rules: two or more labels, written in plain ASCII, and never an IP address or \`localhost\`. An internationalized name goes in its \`xn--\` form (\`xn--mnchen-3ya.de\` for \`münchen.de\`), and the command says so when you give it the other form. Write \`--webvh\` as plain text: \`%XX\` escapes are refused.

Running \`vouch init --webvh\` again for the same log address keeps the identity already there and prints the log address, however the domain is spelled (\`example.com\`, \`EXAMPLE.com\`, \`example.com:443\` or \`example.com/\`).

The key is an Ed25519 key, and the log lists it as \`#key-1\`. It has no post-quantum key: adding one takes a later log entry, which other did:webvh tools can write (see "Changing keys later").

## Test before you host

The log is fetched over HTTPS only, and \`localhost\` is not a did:webvh location, so a local web server cannot stand in for the real address. Hand the verifier the log file instead. On the command line, \`--did-log\` reads a log file that is not hosted yet:

\`\`\`bash
vouch sign hello > cred.json
vouch verify cred.json --did-log did.jsonl
\`\`\`

On the machine that made the identity, plain \`vouch verify cred.json\` also works: it uses the hosted log when it can fetch one, and the log saved beside the identity when nothing is hosted yet, and it says which one it used.

## In Python

\`\`\`python
import vouch
from vouch import Signer
from vouch.did import webvh as did_webvh

keys = vouch.generate_identity()
did, log = did_webvh.create_log(keys, "example.com")
keys.did = did
print(did)                               # a new DID each run: did:webvh:<SCID>:example.com
print(did_webvh.did_webvh_to_url(did))   # https://example.com/.well-known/did.jsonl

signer = Signer.from_keypair(keys)
credential = signer.sign(
    intent={"action": "read", "target": "ledger", "resource": "https://bank.example.com/ledger"}
)

# Until did.jsonl is online, hand the log to the verifier yourself.
ok, passport = vouch.verify(credential, did_log_fetcher=lambda url: log)
print(ok, passport.iss == did)           # True True
\`\`\`

\`create_log\` takes an Ed25519 private key, a \`Signer\`, a key pair from \`generate_identity\` or a private JWK, and a domain with an optional \`path=\`. Once the log is served at its address, \`vouch.verify(credential)\` fetches it on its own.

To test before you host, \`did_log_fetcher=\` is a function that takes the URL and returns the log bytes. This one serves a local file:

\`\`\`python
import vouch
from vouch import Signer
from vouch.did import webvh as did_webvh

keys = vouch.generate_identity()
did, log = did_webvh.create_log(keys, "example.com")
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
print(ok, passport.iss == did)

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

The log has one entry. Its \`updateKeys\` is your key, which is the key allowed to sign the next entry, and \`portable\` is false, so the DID stays on this domain. The DID document inside lists the same key as \`#key-1\` under \`assertionMethod\`, which is the key credentials are checked with.

## Changing keys later

Vouch Protocol writes the first entry. To add entries later, for a new key, pre-rotation or deactivation, use the did:webvh tools listed at [didwebvh.info](https://didwebvh.info) and sign the new entry with the key in \`updateKeys\`. Vouch Protocol verifies the longer log the same way.

See also: [Verifying a did:webvh Issuer](/help/#verify-did-webvh)

## Verifying a did:webvh issuer {#verify-did-webvh}

### What you are checking

A did:webvh DID is a did:web DID with a signed history. Instead of one JSON file, the domain serves a log called \`did.jsonl\`: one line per change, each line chained to the one before by a hash and signed by a key the previous line allowed. Vouch Protocol reads every line, checks every hash and signature, and uses the latest line's \`state\` as the DID document. If any line is wrong, the whole log is refused.

The log lives at \`https://{domain}/.well-known/did.jsonl\`, or \`https://{domain}/{path}/did.jsonl\` when the DID has path parts. Nothing else is hosted.

Verifying a credential from a did:webvh issuer works like did:web: the key the proof names must be listed under \`assertionMethod\` in the latest state, and a state that lists an ML-DSA-44 key makes the post-quantum proof required. The Python snippet below makes its own one-entry log, so it runs anywhere \`vouch-protocol\` is installed. The TypeScript and Go snippets read the example log in the repository's \`test-vectors/did-webvh/\` folder, so they need a source checkout (\`git clone https://github.com/vouch-protocol/vouch\`). Nothing in them touches the network.

### Verify from the command line

\`vouch verify cred.json\` checks a did:webvh credential. On the machine that made the identity with \`vouch init --webvh\`, it uses the hosted log when it can fetch one, and the log saved beside the identity when nothing is hosted yet. It says which one it used.

To check against a log file that is not hosted yet, pass it (the option can be repeated):

\`\`\`bash
vouch verify cred.json --did-log did.jsonl
\`\`\`

When no log can be read, the refusal names the URL the log must be hosted at and the ways to fix it: host the log there, give the check the log file with \`--did-log\`, or pass the issuer's public key with \`--key\`. When a log file does not verify, the message says why. \`vouch trust example.com\` means \`did:web:example.com\`, and it says that a did:webvh issuer is trusted by its exact DID.

The log is fetched over HTTPS only, and \`localhost\` is not a did:webvh location. To test from Python before you host, pass \`did_log_fetcher=\` (see "Issuing as a did:webvh DID").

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

\`did_webvh.resolve_did_webvh_sync(did)\` fetches the log over HTTPS (no redirects, public addresses only, a size cap and one deadline). Give it a record of the newest version seen, and a log that later comes back shorter, or with a different history, is refused. Make the record once and pass the same one every time, as the last lines of the snippet do. Here \`fetch=\` hands over the local copy; leave it out to fetch over HTTPS.

\`vouch.verify(credential)\` and \`Verifier\` (including \`await Verifier.averify(...)\`) do all of this for you when the credential's issuer is a did:webvh DID, and they keep one record for the whole program (\`did_webvh.DEFAULT_RECORD\`). Pass \`did_webvh_record=\` to use your own, for example one store shared by several servers, and \`did_log_fetcher=\` to hand over the log yourself, as in \`vouch.verify(credential, did_log_fetcher=lambda url: log)\`. A log from your own fetcher is checked in full every time. A state they have checked is reused for up to five minutes, or less when the log's \`ttl\` asks, and only while the record has seen nothing newer. \`Verifier.averify\` resolves did:webvh the same way as \`Verifier.verify\`.

When a verifier sees a log that ends in a deactivation, it records that version, so the copy of the log from before the deactivation is refused afterwards. A record object you write yourself and share between servers must keep the higher version when \`put\` is called (compare, then set), as \`MemoryVersionRecord\` does. The library also reads the record again just before it puts, and never moves it back.

Every limit on a log is a whole number from 1 to 2^53 - 1. \`WebvhLimits(max_bytes=...)\` may go up to 5 MiB, and \`max_line_bytes\` may be raised too (a line is never longer than the log). The other limits cannot go past their defaults.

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

\`signer.VerifyDIDWebVHLog(did, log, time.Now(), signer.DIDWebVHOptions{})\` checks bytes you already hold. A refusal is a \`*signer.DIDWebVHError\` with \`Code\`, \`Text\` and \`Entry\` (the log line at fault).

### Trusted roots and error codes

A did:webvh trusted root is the exact DID, SCID included: \`vouch trust did:webvh:Qm...:example.com\`. A bare domain always means its did:web, never a did:webvh DID.

The error codes are \`invalidDid\`, \`notFound\`, \`unsupported\`, \`deactivated\`, \`tooLarge\`, \`timeout\` and \`fetchFailed\`. Vouch Protocol resolves \`did:webvh:1.0\` logs without witnesses, for DIDs that stay at one location, with domains written in ASCII (an internationalized name in its \`xn--\` form). A log outside that scope gets the code \`unsupported\`.

See also: [Issuing as a did:webvh DID](/help/#issue-did-webvh) and [What is did:webvh and when should I use it?](/faq/#concepts)
`,
      },
      {
        id: 'hybrid-pq',
        title: 'Post-quantum signing',
        summary:
          'How to make your signatures safe today and ready for the day quantum computers break Ed25519.',
        body: `
## Install dependencies

Python:

\`\`\`bash
pip install vouch-protocol
\`\`\`

(\`pqcrypto\` is bundled by default. It provides ML-DSA-44 via the PQClean reference and ships prebuilt wheels for all mainstream Python + platform combinations, so no compiler is needed.)

TypeScript: included with \`@vouch-protocol-official/sdk\`, nothing to add.

Go:

The Cloudflare circl dependency is already transitive in the sidecar.

## Sign

Python:

\`\`\`python
import vouch
from vouch import Signer, generate_identity

keys = generate_identity("agent.example.com")
signer = Signer(private_key=keys.private_key_jwk, did=keys.did)
signed = signer.sign_hybrid(
    action="submit_claim",
    target="claim:HC-001",
    resource="https://insurance.example.com/claims/HC-001",
)

# Check it. The verifier needs the ML-DSA-44 key as well as the Ed25519 key.
# A did:web DID lists it in its DID document; for a local check, pass it.
ok, passport = vouch.verify(
    signed,
    public_key=keys.public_key_jwk,
    mldsa44_public_key=signer.public_key_mldsa44(),
)
\`\`\`

TypeScript (save it as a \`.mts\` file, because it uses top-level \`await\`):

\`\`\`ts
import { Signer, verify, generateIdentity } from '@vouch-protocol-official/sdk';

const keys = await generateIdentity('agent.example.com');
const signer = new Signer({ privateKey: keys.privateKeyJwk, did: keys.did! });

// The signer makes its ML-DSA-44 key the first time it signs under the profile.
const signed = await signer.signHybrid({
  intent: {
    action: 'submit_claim',
    target: 'claim:HC-001',
    resource: 'https://insurance.example.com/claims/HC-001',
  },
});

const result = await verify(signed, keys.publicKeyJwk, {
  mldsa44PublicKey: signer.publicKeyMLDSA44(),
});
\`\`\`

Go sidecar: set \`"signing": {"hybrid": true}\` in its policy file. If the identity is an older one without a post-quantum key, run \`vouch init --did <did> --add-post-quantum-key\` first.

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
      "proofValue": "u<base64url-nopad(mldsa44_sig)>"
    }
  ]
}
\`\`\`

This is a Data Integrity proof set. Each proof is computed over the same document with only its own proof configuration, so each proof verifies on its own, and both must verify for the credential to be accepted.

Note the proof value encodings: \`eddsa-jcs-2022\` uses base58btc multibase (the value starts with \`z\`), and \`mldsa44-jcs-2024\` uses base64url-nopad multibase (the value starts with \`u\`), the encoding the W3C Quantum-Resistant Cryptosuites specification defines. Decode by the multibase prefix.

The earlier \`mldsa44-jcs-2026\` identifier still verifies. The earlier composite \`hybrid-eddsa-mldsa44-jcs-2026\` proof, whose single proofValue concatenated the two signatures, is refused by every verifier as of 4.0 (a verifier answers "a proof uses an unsupported cryptosuite"). Issue such credentials again as a proof set.

## A third proof: SLH-DSA

A proof set can also carry an \`slhdsa128-jcs-2024\` proof (SLH-DSA-SHA2-128s, the hash-based signature of FIPS 205), next to the ML-DSA-44 proof or in its place. The Ed25519 proof is always there, and every proof in the set must verify. The SLH-DSA key sits in the \`#key-3\` slot, and its Multikey is base64url (it starts with \`u\`), the form the W3C Quantum-Resistant Cryptosuites draft uses. Its signature is 7,856 bytes, so the credential grows by about 10.5 KB.

Add the key with \`vouch init --domain <your domain> --add-post-quantum-key --slh-dsa\`, then publish it with \`vouch did-document --post-quantum\`. A signer that holds the key adds the third proof on its own.

A verifier that wants particular suites names them in \`vouch-policy.json\`:

\`\`\`json
{
  "version": 1,
  "credential": { "requireSuites": ["eddsa-jcs-2022", "mldsa44-jcs-2024"] }
}
\`\`\`

A credential whose proofs lack one of the named suites is refused with "the credential's proofs do not include a required cryptosuite". Leave the setting out and nothing changes.

A policy can also pin an issuer's post-quantum keys next to its Ed25519 key, in \`trust.keys\`:

\`\`\`json
{
  "version": 1,
  "trust": {
    "keys": {
      "did:web:agent.example.com": { "ed25519": "z6Mk...", "mldsa44": "z...", "slhdsa128": "u..." }
    }
  }
}
\`\`\`

A pinned post-quantum key checks that suite's proof, and the issuer's credentials must then carry it. An SLH-DSA Multikey starts with \`u\`; the other two start with \`z\`.

## Verifier modes

- **Classical-only verifier** iterates the \`proof\` array and validates the \`eddsa-jcs-2022\` proof. Useful for a verifier that does not yet support ML-DSA-44, and it stays correct because that proof stands on its own.
- **Post-quantum-only verifier** validates the \`mldsa44-jcs-2024\` proof the same way.
- **Vouch Protocol verification** validates both proofs in the set and accepts the credential when both pass.

In Python, \`vouch.verify(credential, mldsa44_public_key=...)\` verifies the whole proof set. If you leave the key out and the issuer's DID document does not publish one, the answer is not valid ("no ML-DSA-44 key to check the post-quantum proof with"), and passing only the Ed25519 key raises \`MissingMLDSA44KeyError\`. In TypeScript, pass \`mldsa44PublicKey\` to \`Verifier.verify\`.

The verifier refuses a downgrade too: when you supply an ML-DSA-44 key, require the post-quantum profile, or the issuer's DID document publishes an ML-DSA-44 key, a credential with only a classical proof is refused.

## DID Document layout

An agent using the post-quantum profile publishes both keys in its DID Document:

\`\`\`json
{
  "id": "did:web:agent.example.com",
  "verificationMethod": [
    { "id": "...#key-1", "type": "JsonWebKey2020", "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519", "x": "..." } },
    { "id": "...#key-2", "type": "Multikey", "publicKeyMultibase": "z4sd..." }
  ],
  "assertionMethod": ["...#key-1", "...#key-2"]
}
\`\`\`

The ML-DSA-44 key uses the registered multicodec \`mldsa-44-pub\` (\`0x1210\`). Each proof names its own verification method, and the verifier uses the key that proof names, which must be listed under \`assertionMethod\`.

## Size and performance

| Property | Ed25519 only | Post-quantum proof set |
|---|---|---|
| Signature size | 64 bytes | 2,484 bytes |
| Credential size (typical) | ~700 B | ~3.2 KB |
| Sign time (M2) | ~50µs | ~3ms |
| Verify time (M2) | ~150µs | ~3ms |

Credentials carrying the proof set exceed typical HTTP header size limits, so transmit them in the request body (Specification §13.4).
`,
      },
      {
        id: 'cross-device-identity',
        title: 'One identity on many devices',
        summary:
          'A key per device, a grant from your root identity, recovery from shares, and signing by any threshold of custodians.',
        body: `
## The idea

Each device makes its own key and keeps it local. Your root identity signs a scoped permission slip (a delegation grant) for each device. A verifier ties any device's action back to your trusted root. Lose a device and you revoke it; lose all of them and you rebuild the root from recovery shares. What moves between devices is authority, never key material.

See it in the browser: the [interactive demos](/demos/identity/#enrollment) show a device acting on a delegated grant, getting revoked, and a root rebuilt from a threshold of Shamir shares.

## Enroll a device

Each device mints its own key. The root delegates a scope to that device's DID.

\`\`\`python
from vouch import Agent
from vouch.identity.fleet import enroll_device

root = Agent("alice.example")
trusted_roots = {root.did: root.public_key_jwk}

phone = Agent()  # a did:key minted on the phone
grant = enroll_device(
    root,
    device_did=phone.did,
    action="charge",
    target="api.bank",
    resource="https://api.bank/invoices",
)
\`\`\`

## Sign and verify

The device signs with its own key, chained under the grant. A verifier checks the whole chain back to the trusted root.

\`\`\`python
from vouch.identity.fleet import verify_delegated_chain

action = phone.sign(
    action="charge", target="api.bank",
    resource="https://api.bank/invoices/42", parent_credential=grant,
)
result = verify_delegated_chain([grant, action], trusted_roots=trusted_roots)
assert result.ok
\`\`\`

## Revoke a lost device

Track devices with a \`DeviceRegistry\` and revoke one when it is lost. Its actions stop verifying; other devices are unaffected.

\`\`\`python
from vouch.identity.fleet import DeviceRegistry

registry = DeviceRegistry()
registry.enroll(phone.did, grant)
registry.revoke(phone.did)

result = verify_delegated_chain(
    [grant, action], trusted_roots=trusted_roots, revoked=registry.is_revoked
)
assert not result.ok
\`\`\`

## Recover the root

Split the identity into shares so any threshold of them bring it back. Distribute the shares to guardians or separate locations. Fewer than the threshold reveal nothing.

The shares carry the whole identity. Each set holds the DID, the Ed25519 key and any further keys, such as the ML-DSA-44 post-quantum key in \`#key-2\`, plus a check value. Shares start with \`vouch-recovery-2:\`.

\`\`\`python
from vouch.identity.recovery import split_identity, recover_identity
from vouch.keys import KeyManager

keys = KeyManager().load_identity("did:web:root.example", password)
shares = split_identity(keys, threshold=2, shares=3)      # give one to each guardian

# Later, on a new device, any 2 bring it back, post-quantum key included.
recovered = recover_identity([shares[0], shares[2]])
KeyManager().create_identity(recovered, password)
\`\`\`

\`recover_identity(shares, did=...)\` names the identity when the shares carry no
DID. Shares from before the \`vouch-recovery-2:\` format do not hold the DID, so
pass the DID to recover them. \`vouch-recovery-2:\` shares made without a DID,
with none from the caller, give the identity's did:key.

In TypeScript, \`splitIdentity({ privateKeyJwk, did, additionalKeys }, { threshold, shares })\`
makes the shares and \`recoverIdentity(shares)\` returns the key, the DID and
\`additionalKeys\`. In Go the whole-identity pair is \`signer.SplitBackup\` and
\`signer.RecoverBackup\` (the older \`SplitIdentity\` and \`RecoverIdentity\` make
seed-only shares). In the Rust core it is \`recovery::split_backup\` and
\`recover_backup\`, and \`recovery_json::split_identity_keys\` and \`recover_identity\`.
For \`vouch-recovery-2:\` shares made without a DID, \`recover_backup\` leaves \`did\`
as \`None\`, while \`recovery_json::recover_identity\` and the bindings give the
did:key. The bindings expose \`recovery_split_identity_keys\` and \`recovery_recover_identity\`
(\`RecoverySplitIdentityKeys\` and \`RecoveryRecoverIdentity\` in .NET,
\`recoverySplitIdentityKeys\` and \`recoveryRecoverIdentity\` in JVM and Swift,
\`vouch_recovery_split_identity_keys\` and \`vouch_recovery_recover_identity\` in C).

Recovery checks its input. Too few shares give a clear error ("this backup needs
N shares"), a damaged or altered share is an error, shares from two different
backups are refused, and a DID passed to recovery that disagrees with the shares
is refused. A share at index 0, a threshold below 2, line breaks inside a share
and loose base64 are refused. Spaces and line breaks around a share are fine.
Shares made before the \`vouch-recovery-2:\` format still recover the Ed25519 key
when you pass the DID. For checked shares, use \`split_identity\`. \`split_secret\` and \`combine_shares\`
work on raw bytes.

Fewer shares than the threshold reveal nothing about the keys.
Splitting checks that the ML-DSA-44 private key belongs to its public key,
with no post-quantum library needed, and refuses a key that does not, or the
same key given twice.

Every SDK (Python, TypeScript, Go, JVM, .NET, C, Swift) exposes the same helpers. See the runnable example in \`examples/cross_device_identity.py\`.

## Signing with several custodians (FROST) {#threshold-signing}

### The idea

FROST(Ed25519) threshold signing splits a key among several custodians so that any threshold of them can produce a signature together, without the full private key ever existing whole at any point, not even during signing. The result is a standard Ed25519 signature, so it verifies exactly like any other Vouch Protocol credential. Every SDK (Python, TypeScript, Go, JVM, .NET, C, Swift) binds the same audited \`frost-ed25519\` core (the Zcash Foundation's RFC 9591 implementation), so every language produces byte-identical results from one implementation.

This is distinct from root-identity recovery above: recovery reconstructs a key once, for a deliberate restore. Threshold signing never reconstructs the key at all, and is meant for live, repeated signing.

See it in the browser: the [interactive demo](/demos/identity/#threshold-signing) shows any threshold of custodians signing together, with the same signature verifying regardless of who signed.

### Generate a threshold identity

A dealer mints \`max_signers\` key shares and a group public key, such that any \`min_signers\` of them can sign together. This mints a fresh threshold-native identity; it does not convert an existing single-key Ed25519 identity into one.

\`\`\`python
from vouch.identity import threshold

generated = threshold.generate_key(min_signers=2, max_signers=3)
# generated.shares: distribute one KeyShare to each custodian
# generated.group_public_key: the identity's public key
\`\`\`

### Sign with a threshold of custodians

\`ThresholdSigner\` runs the full commit / sign-share / aggregate ceremony in one call, for a coordinator that holds enough shares to sign. Pass it straight to \`Signer.from_backend\` and the rest of the Signer, and every verifier, stays unaware a threshold ceremony produced the signature.

\`\`\`python
from vouch import Signer
from vouch.identity.threshold import ThresholdSigner

threshold_signer = ThresholdSigner(generated.shares[:2], generated.group_public_key)

signer = Signer.from_backend(
    did="did:web:agent.example",
    public_key=generated.group_public_key.public_key_jwk,
    sign=threshold_signer.sign,
)
credential = signer.sign(action="read", target="t", resource="https://x/y")
\`\`\`

### Verify

Nothing changes on the verifying side. The aggregated signature is a standard Ed25519 signature, so any Vouch Protocol verifier checks it exactly like a single-key credential:

\`\`\`python
from vouch import Verifier

valid, _ = Verifier.verify(credential, public_key=generated.group_public_key.public_key_jwk)
assert valid
\`\`\`

A true multi-device ceremony, where custodians never share a coordinator process, calls \`threshold.commit\`, \`threshold.sign_share\`, and \`threshold.aggregate\` directly on each device, passing commitments and shares over the network instead of holding every share in one \`ThresholdSigner\`.
`,
      },
      {
        id: 'root-of-trust',
        title: 'A root of trust for agents',
        summary:
          'Make Vouch Protocol the authority for agent identity: pin one root, recognize issuers, and verify any agent by walking a short chain back to the root.',
        body: `
## Why a root of trust

A self-issued Vouch Protocol credential anchors to whatever the agent claims about itself: a domain with \`did:web\`, or a public key with \`did:key\`. That proves the same key signed, but it does not say who stands behind the agent, what model it runs, or who owns it.

The Root of Trust layer adds that authority. A verifier pins one root up front. The root recognizes issuers. A recognized issuer binds an agent's DID to real attributes. A verifier then confirms any agent by walking a short chain back to the single root it already trusts, with no external certificate authority and no central per-agent lookup.

Your agent's own \`vouch init\` identity is unchanged. This is an additive layer; reach for it when a verifier wants identities backed by a named authority.

## The three credentials

All three are ordinary Verifiable Credentials with the same \`eddsa-jcs-2022\` proof used everywhere else in Vouch Protocol.

1. **Root of Trust** (\`VouchRootOfTrust\`): self-issued by the root, so it describes itself. The verifier pins the root DID.
2. **Recognized-issuer** (\`RecognizedIssuerCredential\`): issued by the root. Names an issuer, its \`recognizedActions\` (\`issueAgentIdentity\`, \`issueRobotIdentity\`), and a \`recognizedIn\` pointer back to the root.
3. **Agent identity** (\`AgentIdentityCredential\`): issued by a recognized issuer, where the issuer differs from the subject. Binds the agent's DID to attributes (owner, model, capability class).

## Build a chain in Python

\`\`\`python
from vouch.identity.root_of_trust import (
  generate_did_key_identity, build_root_of_trust,
  build_recognized_issuer, build_agent_identity, verify_identity_chain,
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
identity = build_agent_identity(
  issuer, subject_did=agent_keys.did,
  attributes={"owner": "Example Inc.", "model": "claims-assistant-2",
              "capabilityClass": "financial-read"},
)
\`\`\`

## Verify against the pinned root

\`\`\`python
result = verify_identity_chain(
  identity, recognized,
  trusted_root=root.did,        # the ONE DID this verifier trusts
  root_credential=root_cred,    # optional self-consistency check
)
assert result.ok
print(result.agent_did, result.issuer_did, result.root_did)
print(result.attributes)
\`\`\`

The walk confirms the recognition is signed by the pinned root and grants the required action, then that the identity is signed by that recognized issuer. Pass an \`action_credential\` too and it also confirms the agent signed its own action. On failure the result carries a structured reason showing which link broke.

## Offline and revocation

When the root, issuer, and agent all use \`did:key\`, the whole chain verifies with no network, since each \`did:key\` carries its public key in the identifier. For \`did:web\` issuers, resolve keys over the network or pin them ahead of time.

Both the recognized-issuer and identity credentials accept an optional \`credentialStatus\` (BitstringStatusList). Revoke a recognized issuer to withdraw its authority to vouch for new agents; revoke a single identity to retire one agent. The verifier checks the status during the walk.

## From the command line

Four subcommands drive the lifecycle:

- \`vouch root init\` self-issues a root and mints its key.
- \`vouch root recognize\` issues a recognized-issuer credential.
- \`vouch root issue-identity\` issues an agent identity as a recognized issuer.
- \`vouch root verify-chain\` walks an agent identity back to a pinned root.

Anyone can run \`vouch root init\` and publish the root DID for verifiers to pin. The layer ships in Python, TypeScript, Rust, and Go with a byte-identical wire format, so a chain can span languages and still verify.

## Enroll once, then verify against a root

For the everyday case, two commands wrap the whole flow so verifying an action also verifies the agent identity behind it, not the action alone.

\`vouch agent enroll\` is the local self-host path: a recognized issuer you hold attests an agent DID and writes a portable identity bundle to a file. A bundle staples together the pieces a verifier needs, the agent identity credential, the recognized-issuer credential that proves the issuer is recognized by a root, and optionally an action credential, so you can hand off a single file.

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

\`vouch agent verify\` pins one root DID and checks the whole bundle against it, offline for \`did:key\`:

\`\`\`bash
vouch agent verify --bundle identity-bundle.json --root did:key:z6MkRoot...
# Or leave out --root and list the root in trust.roots of a policy file: --policy vouch-policy.json
\`\`\`

Under the hood \`build_identity_bundle\` packages the pieces and \`verify_bundle\` verifies them, so one check confirms the agent identity against the pinned root as well as any bundled action.
`,
      },
    ],
  },
  {
    id: 'permissions',
    title: 'Permissions and policy',
    aliases: ['accountable-autonomy'],
    description:
      'Say what each agent may do, hand part of that to another agent, and cap spending and call rates. One policy file drives every check.',
    articles: [
      {
        id: 'delegation-chains',
        title: 'Permission chains',
        summary:
          'When a human delegates to an agent that delegates to a sub-agent: how to track each step cryptographically.',
        body: `
## Why chains

When a human principal delegates to an agent that delegates to a sub-agent, you need a verifiable audit trail. The delegation chain answers: who authorized this action, and what was the scope at each step?

See it in the browser: the [interactive demos](/demos/#caveats) show a delegation chain whose caveats block an out-of-envelope action two hops down, and an irreversible action you can veto during a challenge window.

## Three rules

1. Each link is a signed Vouch Protocol credential where the **issuer** is the **subject** of the previous link.
2. No link may be broader than the previous one on action, target, resource, time, rate, or policy. You cannot delegate authority you do not have.
3. The chain must start at a principal you trust (typically a human, or a system root). The verifier is told which ones: the trusted roots.

## Try it first, with did:key (nothing hosted)

A did:key carries its own public key, so a whole chain can be issued and
checked on machines that never talk to a server. Each party runs \`vouch init\`
once, on its own machine, and sends the others its DID (\`vouch whoami\` prints
it).

The company (the principal) grants the agent a narrow part of what it may do:

\`\`\`bash
vouch delegate --to <agent DID> --action submit_claim --target claim:HC-001 --resource orders --valid-for 8h --out grant.json
\`\`\`

The agent passes a narrower part on to a worker. \`--parent\` is the grant the
agent holds, and the file written is the grant chain for the worker:

\`\`\`bash
vouch delegate --to <worker DID> --action submit_claim --target claim:HC-001 --resource orders/HC-001 --parent grant.json --out chain.json
\`\`\`

The worker signs an action under that chain. A credential stays valid for five
minutes unless you pass \`--valid-for\`:

\`\`\`bash
vouch sign --json '{"action":"submit_claim","target":"claim:HC-001","resource":"orders/HC-001"}' --parent chain.json > action.json
\`\`\`

The verifier names the company as the place a chain may start, once, and then
checks:

\`\`\`bash
vouch trust <company DID>
vouch verify action.json
\`\`\`

Without the \`vouch trust\` line the check is refused and the message says the
chain's starting point is not trusted. A worker that tries to sign for a
resource outside its grant (here, \`orders/HC-002\`) is refused while signing.

The same flow in one Python file, with three in-memory identities:

\`\`\`python
import vouch
from vouch import Agent

company, agent, worker = Agent(persist=False), Agent(persist=False), Agent(persist=False)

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
ok, passport = vouch.verify(action, trusted_roots=[company.did])
print(ok, passport.iss == worker.did)   # True True
\`\`\`

A verifier accepts a credential once, so a second \`vouch.verify(action, ...)\`
of the same credential returns \`(False, None)\`. In a demo, pass
\`replay_store=False\` to check it again.

The same flow in TypeScript (save it as a \`.mts\` file):

\`\`\`typescript
import { Agent, grantChain, verify } from '@vouch-protocol-official/sdk';

const company = await Agent.create(undefined, { persist: false });
const agent = await Agent.create(undefined, { persist: false });
const worker = await Agent.create(undefined, { persist: false });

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
const result = await verify(action, undefined, { trustedRoots: [company.did] });
console.log(result.isValid); // true
\`\`\`

The sections below cover the same ideas with did:web identities, which need a DID Document hosted.

## Build a chain in Python

Each credential chains under its parent with \`parent_credential=\`: an action gets one delegation link per grant, and a new grant names its parent by digest. Each grant names its delegate (\`delegatee\`), and the signer refuses a child that is broader than its grant:

\`\`\`python
from vouch import Signer

principal = Signer(private_key=principal_priv_jwk, did="did:web:principal.example.com")
agent = Signer(private_key=agent_priv_jwk, did="did:web:agent.example.com")
sub_agent = Signer(private_key=sub_agent_priv_jwk, did="did:web:sub-agent.example.com")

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

## Pass a grant on

When an agent hands part of its authority to another agent, the new grant names its parent by a digest (a short fingerprint of the exact grant above it), and the agent receiving it is handed the grant chain: a list of grants with the root first. Each step adds one grant, and every grant is tied to its exact parent. A sub-grant handed on alone is refused at signing with "this grant names a parent grant; pass the whole grant chain". Pass the chain instead.

A sub-grant checked on its own with \`vouch verify\` passes its signature and window checks, and its digest comes back in the result as \`parent_grant_digest\`, with the note "This is a sub-grant: verify it with its grant chain." Whether it was made under a trusted chain is checked with its grant chain: verify a credential signed under it, or present the chain as a fleet.

Here the sub-agent from the chain above (the holder of \`chain\`) passes part of its grant to a helper. In Python, the agent that holds a grant (or a chain) passes it on with one call (an \`Agent\` has \`agent.delegate(..., parent_credential=chain)\` for the same job):

\`\`\`python
import vouch
from vouch import grant_chain

helper_did = "did:web:helper.example.com"
sub = vouch.delegate(action="read", target="claim:HC-001", resource="claims/HC-001/notes",
                     to=helper_did, signer=sub_agent, parent=chain)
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

From the command line, \`--parent\` takes the grant or chain file you were handed and \`--out\` writes the chain to hand on. The sub-agent runs the first line, and the helper signs under the result with the second. The action is written out as JSON so it stays inside the grant:

\`\`\`bash
vouch delegate --to did:web:helper.example.com --action read --resource claims/HC-001/notes --parent chain.json --out sub-chain.json
vouch sign --json '{"action":"read","target":"claim:HC-001","resource":"claims/HC-001/notes"}' --parent sub-chain.json
\`\`\`

Chains built the older nested way still verify.

For the one-line path, the principal can issue the grant with \`vouch.delegate(..., to=agent_did)\` and the agent's tools can be wrapped with \`vouch.sign_tools([...], parent=grant, action=..., target=..., resource="invoices/{invoice_id}")\`, where the resource names what each call acts on and sits under the grant's resource. A child credential can only be issued by the delegate its grant names, and only within the grant.

## What narrowing means

- Action and target are a string or a list of strings, and the child's set must sit inside the parent's. \`"*"\` is an ordinary string, not a wildcard.
- The child's resource is the parent's, or extends it at a \`/\`: \`claims\` covers \`claims/HC-001\`, but \`claims/*\` is a literal name and covers nothing below it. A resource with a \`.\` or \`..\` segment, a backslash, \`%2F\` or \`%5C\` is refused.
- The child's validity window sits inside the parent's.
- A rate never allows a burst the parent forbids: under 10 an hour, 240 a day is refused (all 240 could land in one hour), and 2 every 12 minutes is allowed.
- Numeric policy limits narrow by name: a \`max*\` limit can only be lowered and a \`min*\` limit can only be raised, and \`policy.maxSpend\` caps the \`amount\` of every action under the grant.
- A dimension a link leaves out is inherited from its parent. A dimension written as \`null\` is refused.

## Verify

Tell the verifier where the chain may start. A bare domain means its did:web, and a did:webvh root is always the exact DID:

\`\`\`python
import vouch

ok, passport = vouch.verify(action, trusted_roots=["principal.example.com"])
\`\`\`

Or, at the command line, save it once with \`vouch trust principal.example.com\`: \`vouch verify credential.json\` then uses it. The command writes \`trust.roots\` in \`$VOUCH_DIR/policy.json\` (\`~/.vouch/policy.json\` by default), which only the command-line tools read. In code, name the roots yourself with \`trusted_roots=\`, or load a policy file whose \`trust.roots\` lists them and pass \`policy=\`. A chained credential with no trusted roots is refused, and the message names the chain's root and the \`vouch trust\` command that fixes it.

Each link carries the signed grant it came from. The verifier checks every grant's signature, that it sits under the grant before it (a mismatch is refused with \`delegation_parent_mismatch\`), that it names the next delegate, that it is current, that the chain starts at a trusted root, and that no step is broader than the one before it. There is no fixed depth limit; a chain larger than 1 MiB is refused before any signature is checked. Grant issuers' keys come from did:key, their did:web DID documents, the latest state of their did:webvh logs, a \`trusted_roots\` map, or \`key_resolver=\`. To check a did:web chain with nothing hosted, hand the verifier the key of every DID in the chain, the signer included:

\`\`\`python
import vouch
from vouch import Agent

# Three did:web identities, checked here with nothing hosted.
company = Agent("company.example", persist=False)
agent = Agent("agent.example", persist=False)
worker = Agent("worker.example", persist=False)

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
ok, passport = vouch.verify(
    action,
    trusted_roots=[company.did],   # where the chain may start
    key_resolver=keys.get,         # did -> key
)
print(ok)   # True
\`\`\`

The \`trusted_roots\` map form (\`trusted_roots=keys\`) works too when it lists every DID in the chain, the signer included. Every DID in that map is also a trusted starting point, so the \`key_resolver\` form above, with \`trusted_roots\` naming the root alone, is the narrower choice.
`,
      },
      {
        id: 'policy-file',
        title: 'The policy file',
        summary:
          'Write vouch-policy.json once. Every guard, the MCP signer, the validator, the sidecar and the media server read it.',
        body: `
## What it is

One file says who may call, what each caller may do, how old a credential may be and what the network settings are. It is the same file for every guard, for the MCP signer, for the validator, for the sidecar and for the media server. You write it once, check it, and point each service at it.

\`\`\`bash
vouch policy init --target api.example.com
vouch policy check
\`\`\`

\`vouch policy init [FILE] [--target T] [--force]\` writes a starter file (\`vouch-policy.json\` by default, and it will not overwrite one without \`--force\`). \`vouch policy check [FILE]\` loads the file, lists every problem with its place in the file, and prints the policy as it will be applied, with every default filled in.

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
| \`credential\` | \`maxLifetime\`, \`maxPresentationLifetime\`, \`clockSkew\`, \`requirePostQuantum\`, \`requireSuites\`, \`maxBytes\` |
| \`checks\` | \`revocation\`, \`chain\` (\`"auto"\` or \`"required"\`), \`requireResource\` |
| \`rules\` | A list of \`{did, allow: [{id, action, target, resource, tier}]}\`. \`"*"\` matches any DID. In a resource, \`*\` is one path segment and \`**\` is any number |
| \`freshness\` | \`defaultTier\`, \`authorityEpochMaxStep\`, and the tiers \`routine\`, \`sensitive\` and \`critical\` |
| \`network\` | \`replayStore\`, \`didResolution\`, \`fetchHosts\`, \`fetchBudget\`, \`allowedHosts\`, \`allowedOrigins\`, \`workers\`, \`maxPending\` and more |
| \`heartbeat\` | \`trustedValidators\`, \`quorum\`, \`client\`, \`validator\` |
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

Unknown keys, duplicate keys, \`NaN\`, and a file other users can write to are refused. Every problem is listed with its JSON pointer, so you fix them all in one pass. A JSON Schema ships in the repository at \`schemas/vouch-policy-1.json\`, for editors that check as you type.

## Use it in code

\`\`\`python
from vouch import Guard, load_policy

policy = load_policy()              # the search order above, or load_policy("my-policy.json")
guard = Guard(policy)
\`\`\`

\`vouch.verify(credential, policy=policy)\` applies a policy's \`trust\`, \`credential\`, \`checks\` and \`network\` sections to a plain verification. A credential from an issuer the policy does not trust comes back not valid, with the reason "the policy does not trust this issuer".

\`\`\`ts
import { Guard, loadPolicy } from '@vouch-protocol-official/sdk';

const guard = new Guard(loadPolicy());
\`\`\`

## Trusted roots for the command line

\`vouch trust <DID or domain>\` and \`vouch untrust\` write \`trust.roots\` in \`$VOUCH_DIR/policy.json\` (\`~/.vouch/policy.json\` by default). Only the command-line tools read that file. A library verifier reads only what it is given, so a service names its roots in its own policy file.

## Other environment settings

\`VOUCH_POLICY\`, \`VOUCH_DIR\`, \`VOUCH_REPLAY_STORE\`, \`VOUCH_SIDECAR_HOST\`, \`VOUCH_SIDECAR_PORT\`, \`VOUCH_SIDECAR_TOKEN\`, \`VOUCH_MCP_TRANSPORT\`, \`VOUCH_MCP_HOST\`, \`VOUCH_MCP_PORT\`, \`VOUCH_VALIDATOR_HOST\`, \`VOUCH_VALIDATOR_PORT\`, \`VOUCH_VALIDATOR_REVOKE_TOKEN\`, \`VOUCH_VALIDATOR_DATA_DIR\`, \`VOUCH_MEDIA_HOST\`, \`VOUCH_MEDIA_PORT\` and \`VOUCH_MEDIA_TOKEN\` are the other settings a service reads. The one setting that names a signing key is \`VOUCH_KEY\` (see Managing DIDs and Keys).
`,
      },
      {
        id: 'guard-engine',
        title: 'Guards and policy rules',
        summary:
          'One guard engine checks every call the same way, and policy rules say which DID may take which action on which resource.',
        body: `
## One engine, thin adapters

\`Guard(policy).check(credential, Call(...))\` decides whether one call may run. Every adapter finds the credential, builds the call, and turns a refusal into what its framework expects:

- \`vouch.guard.require\` and \`require_all\` for plain functions
- \`vouch.guard.mcp\` for MCP servers
- \`vouch.guard.fastapi\` for FastAPI and Starlette routes
- \`vouch.guard.hasura\` for the Hasura auth webhook
- \`vouch.guard.openai\` (\`check_tool_call\`) for OpenAI tool calls
- \`vouch.guard.a2a\` (\`check_agent_card\`) for A2A Agent Cards

Because they share the engine, they share the defaults. Nothing here is a setting you have to remember to switch on.

## What every guard does

- **Short lived.** A credential may last one hour at most by default (\`credential.maxLifetime\`, never more than 12 hours).
- **Bound to the exact call.** The action, the target and the resource are always compared exactly. A credential for one call does not open another.
- **Works once.** Each accepted credential is remembered and works once. It is marked used only after every other check passed, so a refused call does not use it up.
- **Rules always apply.** A guard that has no rules does not start.
- **HTTP bodies are bound.** The resource is \`METHOD <url>\` with an upper-case method. A POST, PUT or PATCH credential covers the body too (\`POST <url>#sha256:<hex>\`, an empty body hashes zero bytes), and so does a DELETE that has a body. \`bindBody: false\` (\`bind_body=False\` in Python) leaves it as \`METHOD <url>\`.
- **Roots and chains.** With \`trust.roots\` set, an issuer you did not list is accepted when it holds a delegation chain from a root, within its grant (\`acceptDelegates\`). A credential with no chain is accepted only from a root itself.
- **One header.** A credential travels in the \`Vouch-Credential\` header (a SessionVoucher in \`Vouch-Session-Voucher\`).
- **Blocking a DID is revocation.** Give the guard a revocation registry (\`Guard(policy, revocation_registry=registry)\`) to refuse a DID everywhere it appears in a chain.

## Ask it in Python

\`\`\`python
import json
from vouch import Agent, Guard, load_policy
from vouch.exceptions import Refused
from vouch.guard import call_resource, current_passport, require

agent = Agent(persist=False)
json.dump({
    "version": 1,
    "target": "ledger",
    "trust": {"issuers": [agent.did]},
    "rules": [{"did": agent.did, "allow": [{"action": "transfer", "resource": "**"}]}],
}, open("vouch-policy.json", "w"))

guard = Guard(load_policy("vouch-policy.json"))

@require(guard)
def transfer(amount: int, to: str, *, credential: str = "") -> str:
    return f"{current_passport().iss} sent {amount} to {to}"

# The credential names the function and its exact arguments.
resource = call_resource({"amount": 10, "to": "bob"})
credential = agent.sign(action="transfer", target="ledger", resource=resource, valid_seconds=60)
print(transfer(10, "bob", credential=json.dumps(credential)))

try:
    transfer(99, "bob", credential=json.dumps(credential))
except Refused as err:
    print(err.decision.reason)        # credential does not match request
\`\`\`

\`require(guard, action=..., resource=...)\` guards one function, and \`require_all(guard, functions)\` guards several. The credential comes in the \`credential\` keyword. A refusal raises \`vouch.exceptions.Refused\` and its \`.decision\` says why. Inside the body, \`current_passport()\` returns the verified passport. To decide a call yourself, use \`guard.check(credential, Call(action=..., resource=...))\`, which returns a \`Decision\` with \`.allowed\`, \`.reason\`, \`.detail\`, \`.passport\` and \`.rule_id\`.

## Ask it in TypeScript

\`\`\`ts
import { Agent, Guard, policyFromObject, requireGuard, callResource } from '@vouch-protocol-official/sdk';

const agent = await Agent.create(undefined, { persist: false });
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

A refusal carries one of a fixed list of strings, so you can alert on them: \`no credential\`, \`untrusted issuer\`, \`credential did not verify\`, \`credential does not match request\`, \`credential already used\`, \`credential revoked\`, \`credential suspended\`, \`revocation status unavailable\`, \`grant revoked\`, \`grant suspended\`, \`grant status unavailable\`, \`tool is not protected\`, \`no live session\`, \`trust below threshold\`, \`authority not fresh\`, \`unknown did\`, \`no matching rule\`, \`resource outside scope\`, \`invalid resource\`, \`malformed rules\`, and two for a busy guard. The list is \`vouch.guard.REASONS\`.

Over HTTP they map to a status: 401 when the caller is not established, 403 when it is established but not allowed, 503 when the guard could not answer, and 413 when the request is too large.

## Freshness is part of the policy

How fresh a caller's authority must be is the \`freshness\` section of the policy: a trust threshold, whether a live session is required, whether the authority's epoch is enforced, whether a live co-sign is needed, and how old a status list may be. The tiers are \`routine\`, \`sensitive\` and \`critical\`. The trusted validators are \`heartbeat.trustedValidators\`, with \`heartbeat.quorum\` for how many must agree. See Authority Freshness.

## Policy rules {#vouch-shield}

Rules match on the same three fields a credential binds in its intent: an action, a target, and a resource. They are the \`rules\` section of the policy file. Every guard applies them, the MCP signer and the sidecar use them to decide what they sign, and a guard has no way to run without them.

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

Each entry names a DID and the things it may do. An entry's \`target\` falls back to the policy's top-level \`target\`. The DID \`"*"\` matches any DID. An optional \`id\` names the rule in the logs, and an optional \`tier\` (\`routine\`, \`sensitive\` or \`critical\`) sets the freshness tier for the calls the rule allows. Anything not allowed is refused. There is nothing to switch on, and no way to switch it off.

\`vouch policy check\` loads the file, lists every problem it finds, and prints the policy as it will be applied.

### Ask it directly

Normally you do not call the rules yourself, because the guard does. To check a rule on its own, load the \`rules\` section:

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

### Glob semantics

A segment is the text between \`/\` separators. \`*\` matches exactly one segment and never crosses a \`/\`; \`**\` matches any number, including zero, and a trailing \`/**\` also matches the bare prefix. So \`reports/**\` covers \`reports\`, \`reports/q3.txt\`, and \`reports/2026/q3.txt\`, but not \`secrets/keys.txt\`.

A resource with no \`/\` is a single segment, which is what lets \`public.*\` match a table name. \`.\` is a literal character.

### Reasons you can alert on

A decision carries a stable reason string: \`allowed\`, \`unknown did\`, \`no matching rule\`, \`resource outside scope\`, \`invalid resource\`, or \`malformed rules\`. The difference between the middle two matters: one means you may not do this at all, the other means you may do this, but not there.

### Fail closed

Resources are normalised before matching, so \`reports/../etc/passwd\` becomes \`etc/passwd\` and falls outside a \`reports/**\` rule. A path climbing above its own root is refused outright rather than clamped. A policy file that does not load stops the component that reads it, so a broken rule can never quietly turn into allow.

That normalisation is lexical and cannot see a symlink, so a server mapping a resource onto a real path must also confine that path itself.

All implementations are checked against the same shared decision vectors, so a rule means the same thing in every language.
`,
      },
      {
        id: 'budgets',
        title: 'Budgets and rate limits',
        summary:
          'Signed spending limits checked on every payment, and a cap on how many calls one DID can make in a window.',
        body: `
Install with \`pip install vouch-protocol\`. A principal signs a budget credential for an agent, and a \`BudgetVerifier\` says yes or no to each payment against the running tally.

A principal signs a budget credential for an agent. It sets limits per
transaction, per day, per month and per counterparty. A \`BudgetVerifier\`
holds the running tally and says yes or no to each payment.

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
    public_key=principal.get_public_key_multikey(),   # the principal's key
    agent_did=agent.did,                              # the agent that pays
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

- The verifier needs the principal's public key and the paying agent's DID. It
  checks the credential's proof, that the credential is about that agent, and
  that it is inside its validity window. If any of that fails, every payment is
  denied with the reason.
- Amounts are exact decimals above zero. Pass a string or an integer for money
  (\`"40.25"\`). A zero, a negative, a NaN or an out-of-range amount is refused,
  and so is one with more than 30 decimal places. Running totals are added
  exactly, so an amount a hair over a limit is over it.
- Every payment names its currency. When the budget has per-counterparty caps,
  every payment names its counterparty. Names are compared after
  compatibility forms (fullwidth letters, for example) are normalised, case is
  folded, the ideographic full stops become "." and trailing dots are
  dropped, however many there are, so "ACME.COM", "acme。com", "acme.com."
  and "acme.com.." meet the same cap. A name with an invisible or formatting
  character in it (a soft hyphen or a zero-width space, for example), or a
  character that shows as blank space without being a space (the Braille
  blank U+2800 or a Hangul filler), is refused with \`counterparty_invalid\`,
  and so is a name longer than 1024 characters.
  A name with a space anywhere inside it ("acme .com") is refused too, and
  so is a combining mark placed to disguise a letter: one after a Latin,
  Greek, Cyrillic or ASCII character, a digit or punctuation ("acme" plus
  an accent mark), one that starts the name, or a run of more than three.
  Devanagari, Thai and other scripts that write vowels and signs with
  combining marks are accepted, and each such name gets its own cap. A
  domain name is compared in its
  ASCII form, so "bücher.example" and "xn--bcher-kva.example" meet the same
  cap, and a label that does not convert cleanly ("xn--zz.com", "acme..com")
  is refused. DIDs and other names with ":" or "/" are compared as written.
  Letters from different scripts that only look alike stay different names,
  so key a cap by DID where that matters.
- Every payment names what it is for with \`scope\` (default \`"payments"\`). The
  credential lists the scopes it grants, and a scope it does not list is
  refused with \`scope_not_granted:<scope>\`.
- \`check_and_record\` is the call to spend with. It checks and records under one
  lock, so two payments at the same moment cannot both use the same headroom.
  \`check_payment\` only checks, for a dry run, and \`record_payment\` only records.
- The tally lives in the process that holds the verifier.
- \`verify_mandate_within_budget(credential, mandate, budget_public_key=..., agent_did=...)\`
  checks one external payment mandate (a dict with \`amount\`, \`currency\` and
  optionally \`payee\`) against the per-transaction and counterparty limits.
  \`agent_did\` is required: pass the agent you authenticated. A \`payer\` or
  \`agent\` field in the mandate must match it, or the check is refused with
  \`mandate_payer_mismatch\`. A \`payee\` must be a string, or an object whose \`id\`
  is a string (\`counterparty_invalid\` otherwise). Pass \`scope=\` to name what the
  payment is for.

## Reputation checks before a payment

\`evaluate_reputation(value, policy, subject=<DID>, public_key=<issuer key>)\`
decides whether an agent's reputation meets a policy. The \`subject\` is required.
A signed snapshot is checked against the issuer's key, the subject and its
validity window. A plain \`{composite, dimensions}\` dict is accepted only with
\`allow_unsigned=True\`, because nothing signs it.

\`\`\`python
from vouch.profiles.reputation.policy import evaluate_reputation, policy_for_stakes

policy = policy_for_stakes("medium")
score = {"composite": 72.0, "dimensions": {"compliance": 80.0}}
evaluate_reputation(score, policy, subject="did:key:z6MkExample", allow_unsigned=True)
# ReputationDecision(allowed=True, composite=72.0, failures=[])
\`\`\`

## Rate limits {#rate-limits}

Install with \`pip install vouch-protocol\`. A rate limiter says how many calls one key may make in a window.

A rate limiter says how many calls one key may make in a window. The key can
be a DID, an address or anything else you count by.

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

On the fourth call, \`allowed\` is False and \`retry_after\` says how many seconds
to wait.

What to know:

- \`MemoryRateLimiter\` is a sliding window: at most \`max_requests\` in any
  \`window_seconds\`. It serves one process.
- \`RedisRateLimiter(client)\` serves many instances. Trim, count and add run in
  one Lua script, so concurrent callers cannot all pass the same headroom. If
  Redis cannot be reached, it denies by default. \`fail_open=True\` allows
  instead, for deployments where availability matters more than the limit.
  Keep the clocks of all instances in sync.
- \`max_requests\` is a whole number of 1 or more, and \`window_seconds\` is above
  zero. Anything else raises \`ValueError\`.
- \`peek_limit\` reads the state without counting a request. \`reset(key)\` clears
  a key.
- \`CompositeRateLimiter(base)\` applies several named limits at once, for
  example one per DID and one per address. \`check_all\` takes a key for every
  named limit, and a missing key is a denial. A request is counted only when
  every limit has room.
`,
      },
      {
        id: 'accountable-autonomy-overview',
        title: 'Accountable autonomy',
        summary:
          'Make an authorized agent state its reason, wait out a veto, stay inside its limits, prove its output, land in a public log, and lock its intent again before a sensitive step.',
        body: `
Identity and delegation prove who acted and under what authority. They do not, on their own, bound what an already-authorized agent may do, slow down an irreversible action, prove why the agent acted, or make the record public. Five Python SDK modules add exactly that. Each is an ordinary \`eddsa-jcs-2022\` Verifiable Credential, so it verifies across the language SDKs, and each has a runnable example in the repo and a live section on the [interactive demos](/demos/).

## Reasoned Action Proofs

\`vouch.profiles.reasoning\` has the agent state its justification before acting, tie each reason to a real artifact by that artifact's hash, and escrow the justification before execution. An auditor proves the reasoning was not fabricated (\`evidence_unresolved\`, \`evidence_hash_mismatch\`), not rewritten (\`justification_digest_mismatch\`), and committed before the action (\`escrow_after_execution\`).

\`\`\`python
from vouch.profiles.reasoning import build_justification, evidence_anchor, sign_reasoned_action, verify_justification

just = build_justification(intent, [evidence_anchor("user asked", ref="msg:1", evidence=user_message)])
cred = sign_reasoned_action(agent, intent=intent, justification=just)
ok, subject = verify_reasoned_action(cred, agent_pub)
good, reason = verify_justification(just, subject, resolver=lookup)
\`\`\`

See \`examples/reasoned_action_demo.py\` and the [reasoned-action demo](/demos/#reasoned-action).

## Proof of Deliberation

\`vouch.profiles.reasoning.deliberation\` gates irreversible actions. The agent commits and broadcasts a signed intent with a challenge window and named objectors, waits out the window, and survives any veto before a verifier accepts the execute credential. The agent cannot shorten the window (\`challenge_window_not_elapsed\`) or clear its own veto (\`vetoed\`). Reversible actions run with no delay. See \`examples/deliberation_demo.py\` and the [deliberation demo](/demos/#deliberation).

## Executable Caveats

\`vouch.profiles.reasoning.caveats\` attaches live conditions to a delegation link ("only for shipped orders", "under the lifetime spend", "business hours"). Caveats accumulate down the chain and cannot be dropped by a descendant (the verifier requires the chain to root at the grantor, else \`unrooted_capability\`), and every verifier must evaluate every accumulated caveat. A standard caveat library evaluates identically across languages; a custom module-hash caveat is the escape hatch. See \`examples/caveats_demo.py\` and the [caveats demo](/demos/#caveats).

## Inference Provenance

\`vouch.profiles.media.provenance\` binds an output to a fingerprint of the model weights and a Merkle root over the retrieved context, plus the sampler settings. An auditor re-fetches the sources to reproduce the context root (\`context_root_mismatch\` on a substituted context) and re-runs the model on the same seed to byte-compare the output (\`output_mismatch\`, \`weights_mismatch\`). See \`examples/provenance_demo.py\` and the [provenance demo](/demos/#provenance).

## Action Transparency

\`vouch.accountability.transparency\` submits consequential actions to an append-only RFC 6962 Merkle log that signs its size and root as a Signed Tree Head. A verifier demands an inclusion proof that an action is in the log (\`inclusion_failed\`), and a monitor demands a consistency proof that an older tree head is a strict prefix of a newer one (\`consistency_failed\`, \`tree_shrank\`), so the log cannot omit or rewrite an action. See \`examples/transparency_demo.py\`.

## How they compose

None of these verify an agent's mind. Together they make harm hard to hide even for a misaligned agent: it must state a reason on the record, wait out a window a human can veto, stay inside an authority that cannot be broadened, against a decision that is reproducible, in front of a public append-only log.

## Event-triggered intent recheck {#intent-recheck}

### The gap a heartbeat leaves open

A heartbeat proves an agent is still running. It does not prove the agent still means to do what it is about to do. Vouch Protocol renews an agent session on a fixed interval, so there is a window between two heartbeats where nothing is re-checked. Someone who knows the interval could line up a sensitive action to land in that gap, riding on an intent that was locked in earlier.

Event-triggered intent recheck (the secondary seal) closes this. When a sensitive action is about to run, the agent locks its current intent again at that moment and signs it, rather than leaning on the last heartbeat's assurance.

### What the verifier checks

A verifier accepts the action only when the intent seal was made after the most recent heartbeat and recently enough for how sensitive the action is. Consequence tiers 0 to 4 map to a freshness requirement, and the high and critical tiers require a fresh seal.

The agent's own seal time is only its word, so at those tiers the seal must be witnessed: an escrow receipt, signed by an escrow the verifier trusts, that names the agent. The seal time is the receipt's verified \`depositedAt\`. It must come after the last heartbeat and be recent enough for the tier, it can be no later than the action's time, and the action's time must be the verifier's own current time, give or take the clock skew. A missing receipt is refused with \`intent_seal_missing:tier=<n>\`, a seal made too early with \`intent_seal_stale\`. Routine, low-consequence actions are unaffected, so ordinary work does not pay for the extra seal.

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

The last heartbeat time is a string that ends in \`Z\`, and the verifier passes the escrow's key: a seal without it is refused.

### How it fits

The recheck lives in \`vouch.profiles.reasoning\` and \`vouch.heartbeat.intent\` (and the Rust core \`reasoning.rs\`). It composes with the existing Reasoned Action Proofs and Heartbeat Protocol, and it adds no new cryptography: it reuses the \`eddsa-jcs-2022\` signing already there. Think of it as the adversarial mirror of authority freshness: authority freshness asks whether the grant is still current, and the secondary seal asks whether the intent is still current.

### Availability

Event-triggered intent recheck ships in the Python SDK, the Go sidecar (\`VerifyIntentFreshness\`, which takes the escrow key, the verifier's time and the skew), and the core (Rust and WASM), with shared cross-language interop vectors. The MCP server's \`check_intent_freshness\` tool runs the same check.
`,
      },
    ],
  },
  {
    id: 'frameworks',
    title: 'Protecting tools and APIs',
    description:
      'Sign the calls your agent makes from the framework you already use, and refuse calls that arrive without a credential at your MCP server, web API or GitHub repository.',
    articles: [
      {
        id: 'integrations',
        title: 'Framework integrations',
        summary:
          'Ready-made integrations for LangChain, LangGraph, CrewAI, Microsoft Agent Framework, Pydantic AI, AWS Strands, LlamaIndex, the Claude Agent SDK, Mastra, the Vercel AI SDK, Goose, AutoGPT, AutoGen, MCP, Vertex AI, and more.',
        body: `
## Python integrations

Each framework has its own extra, so you install only what you use:

\`\`\`bash
pip install "vouch-protocol[langchain]"
\`\`\`

The names of the extras are \`langchain\`, \`langgraph\`, \`crewai\`, \`autogen\`, \`openai\`, \`agent-framework\`, \`pydantic-ai\`, \`strands\`, \`llama-index\`, \`claude-agent-sdk\`, \`a2a\`, \`goose\`, \`mlflow\`, \`safetensors\`, \`n8n\`, \`adk\`, \`vertex\`, \`streamlit\`, and \`all\` for everything. The code is under \`vouch/integrations/\`:

| Framework | Module | What it does |
|---|---|---|
| LangChain | \`vouch.integrations.langchain\` | Wraps LangChain tools, sync or async, so each call is signed before the tool runs, and signs MCP tool calls with \`SignEachCall\` |
| LangGraph | \`vouch.integrations.langgraph\` | Signs LangGraph tool calls and graph nodes, sync or async, across a graph |
| CrewAI | \`vouch.integrations.crewai\` | Same pattern for crew-style multi-agent flows |
| AutoGPT | \`vouch.integrations.autogpt\` | Command integration for AutoGPT plugins |
| AutoGen | \`vouch.integrations.autogen\` | Tool wrapper for AutoGen conversational agents |
| OpenAI | \`vouch.integrations.openai\` | Signs the tool calls an OpenAI agent makes, across the OpenAI SDK function calling (Chat Completions and the Responses API) and the OpenAI Agents SDK |
| Microsoft Agent Framework | \`vouch.integrations.agent_framework\` | \`sign_tools\` signs each \`FunctionTool\`; \`signing_middleware\` signs every function call, MCP tools included (Python 3.11 or later) |
| Pydantic AI | \`vouch.integrations.pydantic_ai\` | \`sign_tools\` makes a signed toolset from your functions; \`sign_toolset\` wraps any toolset, an MCP server included (Python 3.11 or later) |
| AWS Strands Agents | \`vouch.integrations.strands\` | \`sign_tools\` wraps tools; \`signing_middleware\` on the tool stage signs every call, \`MCPClient\` tools included (Python 3.10 or later) |
| LlamaIndex | \`vouch.integrations.llama_index\` | \`sign_tools\` signs function tools, query engine tools and MCP tools, on the sync and the async path (Python 3.11 or later) |
| Claude Agent SDK | \`vouch.integrations.claude_agent_sdk\` | \`sign_tools\` signs your in-process MCP tools; \`signing_hook\` is a \`PreToolUse\` hook that signs every call, built-in tools included (Python 3.10 or later) |
| A2A | \`vouch.integrations.a2a\` | Binds an A2A (Agent2Agent) Agent Card to a Vouch Protocol identity so two agents can verify each other |
| Streamlit | \`vouch.integrations.streamlit\` | Media-sealing UI helper for Streamlit apps |
| Vertex AI | \`vouch.integrations.vertex_ai\` | Google Vertex AI tool integration |
| Google ADK | \`vouch.integrations.adk\` | Agent Development Kit integration |
| Google APIs | \`vouch.integrations.google\` | Generic Sheets/Docs/Drive integration |
| n8n | \`vouch.integrations.n8n\` | n8n workflow automation node |
| MLflow | \`vouch.integrations.mlflow\` | Signs an MLflow model artifact at registration time, bound to a digest of the whole file tree |
| safetensors | \`vouch.integrations.safetensors\` | Embeds a credential in a .safetensors header, bound to the whole file, complementary to OpenSSF Model Signing |
| Goose | \`vouch.integrations.goose\` | Registers the Vouch Protocol MCP signer as an extension for Block's Goose agent |
| Amnesia | \`vouch.integrations.amnesia\` | Wraps an Amnesia egress decision in a Verifiable Credential for a replayable audit trail |

The receiving side has its own adapters, all built on the one guard engine (see How every guard decides):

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

Every framework above is one install and one import, with the same name:

\`\`\`bash
pip install "vouch-protocol[langchain]"
pip install "vouch-protocol[crewai]"
\`\`\`

\`\`\`python
from vouch.integrations.langchain import sign_tools
\`\`\`

If you used the earlier packages named \`vouch-langchain\`, \`vouch-langgraph\`, \`vouch-crewai\`, \`vouch-openai\`, \`vouch-a2a\`, \`vouch-mlflow\` or \`vouch-safetensors\`, install the extra of the same name instead and import from \`vouch.integrations.<name>\`. The function that wrapped tools, \`protect\`, is \`sign_tools\` in every framework module.

Each integration issues a verifiable credential per call, with optional delegation back to a human principal.

## Sign every tool call

\`\`\`python
from langchain.agents import create_agent
from vouch.integrations.langchain import sign_tools

seen = []
tools = sign_tools([search, fetch_page], on_signed=seen.append)
agent = create_agent(model, tools=tools)
\`\`\`

Sync and async tools are both signed, under the tool's own name, and each call is signed for its own arguments, whether they arrive by position or by keyword. \`create_agent\` from \`langchain.agents\` replaces the deprecated \`create_react_agent\`. \`vouch.current_credential()\` works inside the tool body. For a tool signed by \`sign_tools\`, it also holds the credential right after \`tool.invoke(...)\` or \`await tool.ainvoke(...)\`. Inside an agent or a graph, LangChain and LangGraph run each tool in a copy of the caller's context, so use \`on_signed\` there: it hands you each credential as it is signed. \`SigningRefusedError\` can be imported from \`vouch.autosign\` and from every framework module.

Signing needs an identity (\`vouch init\`, or a \`signer=\` you pass in). With no identity, the call runs unsigned with a warning, so a missing identity never stops the agent.

Call \`autosign()\` before any module runs \`from langchain_core.tools import tool\`. If a module imported it first, \`autosign()\` warns and names the module: wrap those tools with \`sign_tools([...])\`.

With the OpenAI Agents SDK, sign the function and then make the tool: \`function_tool(signed_tool(fn))\`, where \`signed_tool\` comes from \`vouch.integrations.openai\`. \`sign_tools([...])\` also takes a \`FunctionTool\` you already made.

To act under a grant, pass \`parent=grant\` and name what each call acts on with a template:

\`\`\`python
tools = sign_tools([charge, refund], signer=agent, parent=grant,
                target="api.bank", resource="invoices/{invoice_id}")
\`\`\`

A call outside the grant is not run. It raises \`SigningRefusedError\`. Without \`resource=\`, the call's resource defaults to its first argument, which does not sit under the grant, so that raises too. Inside \`create_agent\`, the error is raised out of \`agent.invoke\` and \`agent.ainvoke\`. It is not handed back to the model as a tool error, so catch it around the invoke call.

### What each call spends

When a grant caps spend, each call has to say what it spends. \`vouch.delegate(..., max_spend=100)\` writes the cap into the grant as \`policy.maxSpend\`. On the agent side, \`amount=\` names the argument that holds the amount, or is a function of the arguments, and the amount is signed as \`intent.amount\`:

\`\`\`python
tools = sign_tools([charge], signer=agent, parent=grant,
                target="api.bank", resource="invoices/{invoice_id}", amount="total")
\`\`\`

Under a capped grant, a call with no amount, or one over the cap, does not run. \`amount=\` works on \`vouch.signed\`, \`sign_tools\` and the LangChain, LangGraph, CrewAI and AutoGen wrappers, the OpenAI wrappers, the Google ADK \`VouchIntegrator\` and \`SignEachCall\`.

## MCP tools from a client

Tools loaded from an MCP server with \`langchain-mcp-adapters\` send the credential in the MCP request's \`_meta\`, where a Vouch Protocol protected server reads it. The model never sees it.

\`\`\`python
from langchain_mcp_adapters.tools import load_mcp_tools
from vouch.integrations.langchain import SignEachCall

signing = SignEachCall(session, target="files", resource="{path}")
tools = await load_mcp_tools(session, tool_interceptors=[signing])
\`\`\`

\`target=\` is required. It is the target the server checks calls against, which is the \`target\` in its policy file (the server's name by default), and it is never read from the server. \`resource\` is a template filled from each call's arguments. It has to match what the server's own \`resource=\` function returns for that call, for example \`args["path"]\` above, because a server's \`resource=\` function is not published. A server that publishes a fixed resource for a tool is refused: pass \`resource=\` to say what the call acts on. With no \`resource=\`, the credential covers the call's exact arguments, which is what a protected server expects by default.

Use one \`SignEachCall\` per server, and put it last in \`tool_interceptors\`. With \`MultiServerMCPClient\`, give it the same connections, and each call is signed for its server's name in that dictionary:

\`\`\`python
connections = {"calendar": {...}, "notes": {...}}
signing = SignEachCall(connections=connections)
client = MultiServerMCPClient(connections, tool_interceptors=[signing])
tools = await client.get_tools()
\`\`\`

It refuses a call that \`langchain-mcp-adapters\` would send to a different server, and it needs \`langchain-mcp-adapters>=0.3,<0.4\`: \`pip install 'langchain-mcp-adapters>=0.3,<0.4'\`.

## Agent Framework, Pydantic AI, Strands, LlamaIndex, Claude Agent SDK and Mastra {#more-agent-frameworks}

These six wrappers sign every tool call in code, before the tool runs. Think of a signed work order: before the tool runs, the wrapper writes down who is asking (the agent's identity), what it wants to do (the tool's name) and what it is acting on (the call's arguments), and signs that.

| Framework | Install | Entry points |
|---|---|---|
| Microsoft Agent Framework | \`pip install "vouch-protocol[agent-framework]"\` | \`sign_tools\`, \`signing_middleware\` |
| Pydantic AI | \`pip install "vouch-protocol[pydantic-ai]"\` | \`sign_tools\`, \`sign_toolset\` |
| AWS Strands Agents | \`pip install "vouch-protocol[strands]"\` | \`sign_tools\`, \`signing_middleware\` |
| LlamaIndex | \`pip install "vouch-protocol[llama-index]"\` | \`sign_tools\` |
| Claude Agent SDK | \`pip install "vouch-protocol[claude-agent-sdk]"\` | \`sign_tools\`, \`signing_hook\` |
| Mastra (TypeScript) | \`npm install @vouch-protocol-official/sdk @mastra/core\` | \`signMastraTools\` |

On every call:

1. The call is signed as a Vouch Protocol credential. The action is the tool's name. The target is the one you give, else the granted target, else \`<framework>:tool\`. The resource is the one you give, else the JCS form of the call's arguments, which is what a guard compares by default.
2. Under a grant (\`parent=\`), the call is signed as a link of that grant's chain, so the grant can only narrow what the agent may do.
3. If the call cannot be signed, the tool does not run. The model gets the refusal as the tool's answer, starting with \`Refused by Vouch Protocol, so the tool did not run:\`, so it sees why and the run goes on. Pass \`on_refused="raise"\` (TypeScript: \`onRefused: 'throw'\`) to raise \`SigningRefusedError\` instead.

These wrappers never run a tool unsigned. A call is refused when there is no identity to sign it (run \`vouch init\`, or pass \`signer=\`), when it reaches outside the grant, when it spends more than the grant's \`maxSpend\` (or does not say what it spends under a grant that caps spend), or when the grant has expired.

Every wrapper takes the same options: \`signer\`, \`parent\`, \`action\`, \`target\`, \`resource\` (a string, a template such as \`"calendar:{user}/{day}"\` filled from the call's arguments, or a function), \`amount\`, \`valid_seconds\`, \`on_signed\` and \`on_refused\`.

\`\`\`python
import vouch
from vouch.integrations.strands import sign_tools

grant = vouch.delegate(action="read_day", target="calendar",
                       resource="calendar:alice", to=agent_did, signer=person)
tools = sign_tools([read_day], parent=grant, resource="calendar:{user}/{day}")
\`\`\`

A call for Alice's Monday runs. A call for Bob's Monday is refused, because \`calendar:bob/monday\` is not inside \`calendar:alice\`.

A few things to know per framework:

- **Microsoft Agent Framework**: \`sign_tools\` copies each tool and signs the arguments the framework validated. For the tools of an MCP server, add \`signing_middleware(...)\` to the agent's \`middleware\`.
- **Pydantic AI**: tools you register with \`@agent.tool\` go to the agent's own toolset, which is not wrapped. Pass them through \`sign_tools\` instead.
- **AWS Strands**: register \`signing_middleware(...)\` on \`ExecuteToolStage\`. It signs after any Input middleware has run, so it signs what the tool runs with.
- **LlamaIndex**: a workflow \`Context\` argument is not part of the signed arguments.
- **Claude Agent SDK**: the \`PreToolUse\` hook denies a call that cannot be signed, with the refusal as the reason Claude sees, and never raises. Keep \`on_failure="block"\` on its \`HookMatcher\`, and put it after any hook that rewrites the input. Claude Code names an MCP tool \`mcp__<server>__<tool>\`; \`action=mcp_server_action("calendar")\` signs that server's tools under their own names.
- **Mastra**: \`signMastraTools\` takes the record of tools made with \`createTool\`. Each tool keeps its class, and its context carries \`vouchCredential\`. The options are those of \`signAiSdkTools\`.

Where a framework has two entry points (a tool wrapper and a middleware or hook), use one of them per tool, so each call is signed once. Each one has an offline example in [examples/05_integrations/](https://github.com/vouch-protocol/vouch/tree/main/examples/05_integrations) (\`11_agent_framework.py\` to \`16_mastra.ts\`).

## TypeScript integrations

| Framework | Function | What it does |
|---|---|---|
| Vercel AI SDK (5 and later) | \`signAiSdkTools\` | Signs each tool of the record you pass to \`generateText\` or \`streamText\` |
| Mastra | \`signMastraTools\` | Signs each tool of the record you give a Mastra Agent; default target \`mastra:tool\` |

For the Vercel AI SDK (version 5 and later), \`signAiSdkTools\` signs each tool before it runs:

\`\`\`typescript
import { Agent, signAiSdkTools } from '@vouch-protocol-official/sdk';

const agent = await Agent.create();
const tools = signAiSdkTools({ getWeather }, { signer: agent, target: 'weather-api' });
await generateText({ model, tools, prompt: 'Weather in Paris?' });
\`\`\`

A call that cannot be signed answers the model with the reason, or throws with \`onRefused: 'throw'\`. The tool gets its credential as \`vouchCredential\` in its call options.

\`packages/sdk-ts/src/integrations/amnesia.ts\` is the Amnesia egress-decision bridge. For MCP servers written in TypeScript, \`@vouch-protocol-official/mcp-guard\` is a thin adapter over the SDK's \`Guard\` (\`McpServer\`, \`guardServer\` and \`VouchRefusedError\`).

## Policy rules

Rules decide whether a call may run. They are the \`rules\` section of the policy file, and every guard applies them. See the Policy rules guide below.

## No framework? Use the standalone packages

The framework adapters above are conveniences, not requirements. If you are not on one of these frameworks, integrate Vouch Protocol directly.

The signing and verification core ships as an installable package in every major language: \`pip install vouch-protocol\`, \`npm i @vouch-protocol-official/sdk\`, plus Rust (\`vouch-core\`), JVM (\`io.github.vouch-protocol:vouch-core\`), .NET (\`VouchProtocol.Core\`), Swift (\`VouchCore\`), C, and WebAssembly. See the [Tools page](/tools/) for the full list and install commands.

For a language-agnostic drop-in, three standalone services need no framework and no SDK:

- **\`vouch-mcp-signer\`** (\`pip install vouch-mcp-signer\`, or \`pip install "vouch-protocol[mcp-signer]"\`) a Model Context Protocol server any MCP client (Claude Desktop, Cursor, any agent) can call to sign and verify credentials, scan for leaked keys, decode DIDs, delegate authority, gate actions, check trust, disclose AI origin, and score reputation. \`vouch mcp-signer\` starts the same server.
- **\`vouch media serve\`** an HTTP server for media provenance: C2PA image signing, QR badge overlay, and audio watermarking. It listens on \`127.0.0.1:21001\` and signs with the key \`VOUCH_KEY\` names. Another address needs a token (\`VOUCH_MEDIA_TOKEN\`).
- **\`vouch-sidecar\`** the Go signing daemon that mints credentials over localhost for any language, keeping the key out of the model's process. The same sidecar serves the browser extension.
`,
      },
      {
        id: 'protected-mcp-server',
        title: 'A protected MCP server',
        summary:
          'Change one import so every tool on your MCP server refuses to run without a credential that authorises the call.',
        body: `
An MCP server built this way will not run a tool unless the call arrives with a Vouch Protocol credential that verifies, comes from an issuer you trust, authorises that exact call, and passes your rules.

## Install

\`\`\`bash
pip install "vouch-protocol[mcp]"
\`\`\`

## Change one import

\`\`\`python
from vouch.guard.mcp import FastMCP     # replaces: from mcp.server.fastmcp import FastMCP

mcp = FastMCP("files")                   # reads vouch-policy.json

@mcp.tool(resource=lambda args: args["path"])
def read_file(path: str) -> str:
    return open(path).read()
\`\`\`

That is the whole integration. Every tool registered on this server is protected by default, whether you add it with \`@mcp.tool()\`, \`mcp.add_tool(fn)\` or \`FastMCP(tools=[...])\`. The credential arrives in the request's \`_meta\` and is checked before your function runs, so your function body is unchanged. A server built another way can call \`vouch.guard.mcp.guard_server(server, guard=Guard(policy))\`, which guards every tool on it. That includes a server built on the MCP SDK's low-level \`Server\`: the guard wraps its \`tools/call\` handler, so a handler registered later is guarded too. If \`guard_server\` cannot reach a server's dispatch, it raises \`TypeError\` rather than leaving the server unguarded. A server with a tool that reached the SDK some other way refuses to run, and refuses a call to that tool.

## Write the policy file

One file, \`vouch-policy.json\`, says who may call and what each caller may do. \`vouch policy init --target files\` writes a starter. The server finds it in the folder it runs from, or at \`VOUCH_POLICY\`, or you pass \`FastMCP("files", policy=...)\`.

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

In a resource pattern, \`*\` matches exactly one path segment and \`**\` matches any number. So \`reports/**\` covers \`reports/q3.txt\` and \`reports/2026/q3.txt\`, but not \`secrets/keys.txt\`. Paths are normalised first, so \`reports/../etc/passwd\` cannot slip through.

## Run it

\`\`\`bash
python3 server.py
\`\`\`

The server prints one line when it starts, naming its target, the policy file and how many issuers and roots it trusts. A policy that says nobody may call (no \`trust.issuers\`, \`trust.keys\` or \`trust.roots\`) or has no rules stops it from starting: it never starts unprotected.

These are the policy settings a server reads:

| Setting | What it does |
|---|---|
| \`target\` | The target a credential must carry. Default: the server's name. |
| \`trust.issuers\`, \`trust.keys\` | The DIDs whose credentials count, and for \`keys\` the key each is checked against. |
| \`trust.roots\`, \`trust.acceptDelegates\` | DIDs or domains a delegation chain must start at. With roots set, an issuer you did not list is accepted when it holds a chain from a root, within its grant. A credential with no chain is accepted only from a root itself. |
| \`checks.chain\` | \`"auto"\` (the default) or \`"required"\`. |
| \`checks.revocation\` | \`false\` skips status-list lookups. Default: on. |
| \`credential.maxLifetime\` | Longest validity a credential may have. Default 1 hour, never more than 12. |
| \`network.replayStore\` | \`"memory"\`, or a \`redis://...\` address that shares the replay store between replicas and is checked once at start: the server refuses to start if Redis does not answer. Needs the \`redis\` extra. |

\`rules\` is not optional: a guard always applies them.

## How the client gets a credential

The client signs each call itself and sends the credential in the MCP request's \`_meta\`, under \`com.vouch-protocol/credential\` (\`vouch.guard.CREDENTIAL_META_KEY\`). That keeps it out of the model's sight. The credential's action is the tool's name, its target is the policy's \`target\`, and its resource is what the tool's \`resource=\` returns. A client cannot read a server's \`resource=\` function, so it has to be told what the server computes.

\`\`\`python
from vouch import sign_intent
from vouch.guard import CREDENTIAL_META_KEY

credential = sign_intent("read_file", target="files", resource="reports/q3.txt",
                         valid_seconds=60)
result = await session.call_tool(
    "read_file", {"path": "reports/q3.txt"}, meta={CREDENTIAL_META_KEY: credential}
)
\`\`\`

Sign a new credential for every call, because each one works once. In LangChain and LangGraph, \`SignEachCall\` does this for every tool call (see Framework Integrations). A client that cannot set \`_meta\` can pass the credential as the optional \`credential\` argument, and \`_meta\` wins when both are present. The \`vouch-mcp-signer\` server's \`sign\` tool also returns a credential, for the actions its own rules allow.

## What you see per call

One line per decision, in the server's log. Allowed calls log at INFO and refused calls at WARNING. Each line carries a digest of the arguments, never the arguments:

\`\`\`
ALLOW  did:key:z6Mkt8AJSrr1WLq8KecbzQvBFv1ynWj7AD5SKS5kzEqJAbPX  read_file  reports/q3.txt  args=sha256:8eaed9be67cd4415
DENY   did:key:z6Mkt8AJSrr1WLq8KecbzQvBFv1ynWj7AD5SKS5kzEqJAbPX  read_file  secrets/keys.txt  args=sha256:4517fe3264c7cc74  resource outside scope
DENY   -  read_file  reports/q3.txt  args=sha256:8eaed9be67cd4415  no credential
\`\`\`

The client sees the refusal as the tool's error text, with the same reason inside it:

\`\`\`
Error executing tool read_file: {"error":"refused","reason":"resource outside scope","tool":"read_file"}
\`\`\`

Read the \`reason\` field from that JSON. The reasons are fixed strings you can alert on, and the tool body never ran. A replayed credential reads \`credential already used\`, and a call with no credential reads \`no credential\`.

## Resource binding

By default a credential authorises one call with one exact set of arguments, so a credential minted for one file will not open another. A credential works once: each accepted credential is remembered, and a second use is refused. The \`resource=\` argument in the example above deliberately loosens that to the path alone, which is what lets a rule glob over directories. Treat that as a policy decision worth making on purpose.

## Opting a tool out

\`\`\`python
@mcp.tool(unprotected=True)
def health() -> str:
    return "ok"
\`\`\`

This logs a warning when the tool is registered and on every call. Anything reachable without a credential should be something you are happy for anyone to call. Resources and prompts are served as the SDK serves them and are not checked, so keep anything that acts, or reads something sensitive, in a tool.

## Why the server and not the model

A model can be talked out of consulting a policy. A tool server cannot: it asks for a credential, checks the signature itself, applies its own rules, and runs nothing if any of that fails.

Working examples live in \`examples/mcp_server/\` and \`examples/mcp_server_sqlite/\` in the repository.
`,
      },
      {
        id: 'protect-an-endpoint',
        title: 'A protected web endpoint',
        summary:
          'Add one dependency so an API refuses callers without a credential from an issuer you trust, plus what each other verifier checks.',
        body: `
A route guard sits in front of your handler. It reads the credential from the \`Vouch-Credential\` header, verifies it, checks that it names this exact call, and answers 401, 403, 503 or 413 before your code runs.

## Install

\`\`\`bash
pip install "vouch-protocol[fastapi]"
\`\`\`

That adds FastAPI. The Hasura webhook handler needs Flask (\`pip install "vouch-protocol[hasura]"\`).

## Say who may call you

Who may call, and what each caller may do, is in the policy file. \`vouch policy init --target api.example.com\` writes a starter. This one trusts one issuer:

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
from vouch.guard import Guard, load_policy
from vouch.guard.fastapi import RouteGuard

app = FastAPI()
route_guard = RouteGuard(Guard(load_policy()))      # one per app

@app.post("/charge")
async def charge(passport=Depends(route_guard(action="charge"))):
    return {"agent": passport.iss}
\`\`\`

## How the caller sends the credential

The credential names the action, the target and the exact request. The resource is the method and the URL (\`GET <url>\`), so a credential for a GET cannot be used for a DELETE. For a POST, PUT or PATCH, and a DELETE that has a body, a digest of the body follows (\`POST <url>#sha256:<hex>\`), so a credential for one request cannot be used for another. \`http_resource\` builds it. The caller puts the credential in the \`Vouch-Credential\` header:

\`\`\`python
import json
from vouch import Agent
from vouch.guard import http_resource

caller = Agent(persist=False)      # in your deployment, the issuer is a separate service or agent
body = b'{"amount": 10}'
credential = caller.sign(
    action="charge",
    target="api.example.com",
    resource=http_resource("POST", "https://api.example.com/charge", body),
    valid_seconds=60,
)
headers = {"Vouch-Credential": json.dumps(credential)}
\`\`\`

Send those headers with the request. A request without the header gets a 401. Your API only holds the issuer's DID in its policy.

The guard will not be built until the policy says who may call it. Use one of these in \`trust\`:

- \`issuers\`: only these DIDs, with their keys found from the DID (offline for a \`did:key\`, from the DID document for a \`did:web\`).
- \`keys\`: a map of DID to public Multikey, checked offline.
- \`roots\`, with \`acceptDelegates\`: issuers, or the start of delegation chains, you trust.
- \`allowAnyIssuer\`: a deliberately open endpoint, where any caller with a key that resolves (a fresh \`did:key\` is enough) is accepted. The rules still apply.

\`resource=\` on the dependency gives a fixed string or a function of the request, in place of the URL. \`bind_body=False\` leaves the body out. \`credential.maxBytes\` (default 256 KiB) caps what the guard reads, and a header or body over it answers 413. Scheme and host come from the request, so put the app behind a proxy that sets them.

A refusal answers 401 when the caller is not established (no credential, untrusted issuer, did not verify, already used, revoked or suspended), 403 when it is established but not allowed (the call does not match, the rules, freshness), 503 when the guard could not answer (busy, status or replay store unavailable) and 413 when the request is too large. The body carries the reason, one of a fixed list of strings.

## Each credential works once

A guard remembers every credential it accepts until it expires, so the same credential cannot be used twice. The second use answers 401 with \`credential already used\`. That memory belongs to one process. With several workers, give them one store in the policy: \`"network": {"replayStore": "redis://..."}\` (needs the \`redis\` extra).

The caller signs a new credential for every request.

## Hasura

\`HasuraWebhook\` takes a guard and the URL of your GraphQL endpoint. The credential comes in the \`Vouch-Credential\` header and names the action \`hasura.request\` and that URL as its resource. The webhook then maps the verified issuer to a Hasura role. Who may call is in the policy file, as for any guard. To refuse a revoked DID, give the guard a revocation registry: \`Guard(policy, revocation_registry=registry)\`.

\`\`\`python
from vouch import Guard, load_policy
from vouch.guard.hasura import HasuraWebhook, RoleMapping

webhook = HasuraWebhook(
    Guard(load_policy()),
    resource="https://api.acme.com/v1/graphql",
    roles=RoleMapping(
        org_roles={"acme.com": "acme_admin"},                         # this exact DID
        org_prefix_roles={"did:web:acme.com:agents:": "acme_agent"},  # every DID under it
    ),
)
ok, session_vars = webhook.authenticate(request.headers)
\`\`\`

\`org_roles\` names exact DIDs. A bare domain such as \`acme.com\` stands for the one DID \`did:web:acme.com\`, and never covers other paths or subdomains of that host. \`org_prefix_roles\` is where you list a prefix that gives its role to every DID under it. \`did_roles\` maps one exact DID. An issuer acting through a delegation chain gets \`delegated_role\`. Success returns \`(True, session variables)\` and a refusal \`(False, {"error": reason})\`. \`create_webhook_app(guard, resource=...)\` serves it as a small Flask app (needs the \`hasura\` extra).

## Models, media, transports and agent cards {#what-each-check-covers}

Each of these checks something specific. Say whom you trust, and the verifier does the rest.

| Item | What the check covers |
|---|---|
| Model files (\`vouch.integrations.safetensors\`, \`vouch.integrations.mlflow\`) | The credential is bound to a SHA-256 over the whole artifact: for safetensors, the whole file except the credential (header, tensor names, dtypes, shapes, offsets and the weights); for MLflow, the whole file tree. Verifying needs \`expected_issuer=\`, \`public_key=\` or \`trusted_roots=\`. Files signed by the first versions are refused, with a reason that asks you to sign them again. |
| C2PA media | A manifest counts as valid only when its own validation state is Valid or Trusted and it reports no failures. A name written into a manifest is not an identity: identity comes from a Vouch Protocol credential bound to it. A version 2 identity covers the DID, name, email, dates, what the image shows, the signing certificate, the title and the claim generator, so an identity copied into another manifest reads as unverified. The result lists \`unverified_fields\` for what no identity covers. Only manifests embedded in the file are read, and nothing is fetched. Audio signing needs a certificate chain and an Ed25519 key. With c2pa-python 0.29 and later, a manifest whose signing CA is not in \`trust_anchors\` is reported invalid (\`signingCredential.untrusted\`), even when a real CA issued the certificate. To check files from real cameras and editing tools, pass the PEM file of the C2PA trust list as \`trust_anchors\` (plus the test CA when you check your own test files). |
| Native media signatures | The signer's key is checked against the DID the record names, and every field the verifier shows is signed. Record version 3.2 is current: it covers the whole file. Versions 3.1 and 3.0 still verify, with a warning, and \`vouch media verify IMAGE --min-version 3.2\` accepts only records that cover the whole file. |
| Media server | \`vouch media serve\` (\`vouch.servers.media\`) listens on \`127.0.0.1:21001\`, set with \`VOUCH_MEDIA_HOST\` and \`VOUCH_MEDIA_PORT\` (or \`--host\` and \`--port\`). Every request except the health checks sends \`Authorization: Bearer <token>\`: \`VOUCH_MEDIA_TOKEN\`, or the token the server keeps in \`$VOUCH_DIR/media-token\`, which also limits it to this machine. Any other address needs a token. It signs with the key \`VOUCH_KEY\` names. The policy file's \`network.allowedOrigins\` and \`network.allowedHosts\` say which web origins and host names it serves. Pass \`--trust-anchors\` the PEM file of the C2PA trust list (and your own CA): with c2pa-python 0.29 and later, \`/verify\` reports every manifest whose CA is not in it as invalid, including images the server signed itself. A PEM file with text around the certificates is accepted. |
| Signing sidecar and the browser extension | The one Go sidecar (port 8877) is what the browser extension and the SDK clients talk to. A browser origin must be listed in the policy's \`network.allowedOrigins\`, and then every call carries a token (the sidecar makes one in \`~/.vouch/sidecar-token\` when you set none). With \`signing.consent\` set to \`first-use\` or \`always\`, the sidecar asks the person at the machine before it signs, and \`POST /sign/content\` signs text for the extension. |
| Browser extension | A signer you have not trusted shows as "Not verified", with a "Trust this key" button. Trusting a key takes an explicit click and a confirmation, and a later block signed by a different key for the same email shows "Identity Changed!". |
| A2A agent cards | \`vouch.guard.a2a.check_agent_card(guard, card)\` needs the issuer to be in \`trust.issuers\` or \`trust.keys\`. Otherwise the card verifies only when its issuer is the \`did:web\` of the same host as the card's https url. The credential carries a digest of the whole card, so a credential lifted onto another card is refused. |
| AAT chains | \`verify_chain_file(path, expected_root=...)\` takes the root key from your own configuration. The MCP signer reads it from \`--aat-root-key\`. |
| Transports | Outbound requests go to the address that was checked. A rendezvous keeps a record only when its sequence number is newer than the one it holds for that DID, and caps a record's lifetime at 24 hours. The client refuses a record for another facet, a record with no sequence number, and one older than the newest it has accepted. The server limits how fast one source can add new records (answering 429), reads at most 16 KiB per record and holds at most 100,000 records. An envelope's \`content_digest\` is an unkeyed hash that detects accidental corruption. The proof inside the payload is what authenticates it. |
| Claude Code attribution | The hooks sign each edit with an AI-session key kept in \`~/.vouch/attribution-keys/\`. \`vouch attribute verify --ai-key did:key:...\` pins the AI key you expect. |
`,
      },
      {
        id: 'github-app',
        title: 'The Gatekeeper GitHub App',
        summary:
          'Block unsigned commits and enforce your team policy on every pull request, with one click to install.',
        body: `
## What it does

Vouch Gatekeeper listens for \`pull_request.opened\` and \`pull_request.synchronize\` events. For each PR, it verifies commit signatures with GitHub's SSH/GPG infrastructure first, and falls back to the Vouch Protocol registry if a commit is not signed via those mechanisms.

## Zero-config policy

Org member with a signed commit = allow. That is the default; no configuration needed.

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

The app auto-opens a PR on installation to add the protection badge to your README:

\`\`\`md
![Vouch Protected](https://api.vouch-protocol.com/api/badge/{owner}/{repo})
\`\`\`

## Architecture

FastAPI service (\`github-app/main.py\`, ~1000 lines). Webhook endpoint at \`/webhook\`, badge endpoint at \`/api/badge/{owner}/{repo}\`. Setup flow at \`/setup\` redirects through GitHub OAuth and back to \`/setup/callback\`.
`,
      },
    ],
  },
  {
    id: 'deployment',
    title: 'Running in production',
    description:
      'Run the one sidecar that holds your agent\'s key, keep that key in a cloud KMS, fence the agent away from your files, and watch it all with metrics.',
    articles: [
      {
        id: 'sidecar-deployment',
        title: 'Deploying the sidecar',
        summary:
          'Run the signing sidecar in production: where to get it, what it reads, what it serves, health checks and scaling.',
        body: `
## Get the container image

The sidecar is published as a ready-made image for Intel and Arm machines:

\`\`\`bash
docker pull ghcr.io/vouch-protocol/sidecar:latest
\`\`\`

Each release also has its own version tag, such as \`ghcr.io/vouch-protocol/sidecar:0.6.0\`. Pin a version in production. The image holds one binary and runs as a non-root user. This is the one sidecar: the Python \`vouch sidecar\` and the TypeScript \`vouch-sidecar-ts\` commands find this binary and start it (you can also point \`VOUCH_SIDECAR_BIN\` at one you already have, or download the binary for your platform from a \`sidecar-v*\` release on GitHub).

The sidecar needs a policy file, \`vouch-policy.json\`, and does not start without one. Its \`rules\` say what the sidecar may sign, and its \`signing\` section sets how long a credential lasts, whether it signs with the post-quantum profile, and browser consent. \`vouch policy init\` writes a starter and \`vouch policy check\` tells you if it is right.

Run it next to your agent with your identity folder and your policy file mounted read-only:

\`\`\`bash
docker run --rm -p 127.0.0.1:8877:8877 \\
  --user "$(id -u):$(id -g)" -e HOME=/home/vouch \\
  -e VOUCH_SIDECAR_TOKEN -e VOUCH_POLICY=/home/vouch/vouch-policy.json \\
  -v "$HOME/.vouch/keys:/home/vouch/.vouch/keys:ro" \\
  -v "$PWD/vouch-policy.json:/home/vouch/vouch-policy.json:ro" \\
  ghcr.io/vouch-protocol/sidecar:0.6.0 --host 0.0.0.0
\`\`\`

\`vouch init\` saves identity files so only you can read them, so the container runs as your own user. It finds the identity in the mounted folder the same way the sidecar does on your machine.

If the identity is locked with a passphrase, pass it in with \`-e VOUCH_KEY_PASSPHRASE\`. The Go sidecar opens a locked identity with that variable, or asks for the passphrase when run in a terminal. If the variable is set and the identity file is not locked, it refuses to start, so a locked file swapped for an unlocked one is noticed.

Inside a container the sidecar listens on all addresses so the port mapping can reach it, which is why it asks for \`VOUCH_SIDECAR_TOKEN\`. In a Kubernetes pod, where your agent shares localhost with the sidecar, leave \`--host\` and the token out.

Every published image is signed with cosign and carries a build provenance record. To check an image came from this repository's release workflow:

\`\`\`bash
gh attestation verify oci://ghcr.io/vouch-protocol/sidecar:0.6.0 --repo vouch-protocol/vouch
\`\`\`

To build the image yourself, run \`docker build -t vouch-sidecar .\` inside the \`go-sidecar\` folder.

## Key provisioning

Three options in order of recommendation:

1. **Cloud KMS** - mount AWS or Google credentials and start the sidecar with \`--key kms:aws:alias/vouch-agent\` or \`--key kms:gcp:projects/.../cryptoKeyVersions/1\` (or set \`VOUCH_KEY=kms:aws:alias/vouch-agent\`). The private key never leaves the service. A cloud key cannot be combined with \`signing.hybrid\`
2. **Init container** - provision a key file via Vault or AWS Secrets Manager, write it to a tmpfs volume, and point \`VOUCH_KEY\` at the file (or at \`keyring:<did>\`)
3. **The key written inline in \`VOUCH_KEY\`** - acceptable for development only

A key file is the one Multikey format (see "Pointing a service at a key" in [Managing DIDs and Keys](#did-management)). \`vouch keys convert\` turns an older key into one.

## Health check

\`GET /health\` returns 200 OK with a JSON body indicating ready state and last successful signature.

## Observability

The sidecar emits structured JSON logs on stdout. For metrics, run it alongside the Python verifier's Prometheus exporter, or, with the Go sidecar, use its OpenTelemetry exporter (\`--otel-endpoint\`) for distributed tracing.

## Scaling

The sidecar is stateless. Horizontally scale by running multiple instances behind a load balancer. Each instance needs access to the same KMS key (or its own replica of the agent's key for hot-standby).

## The one sidecar {#sidecar-tiers}

There is one sidecar: the Go binary, \`vouch-sidecar\`. It holds the key in its own process and signs over localhost HTTP, so the model never has the key. Use the same one on a laptop and in production.

### Get it

- download it from a \`sidecar-v*\` release at https://github.com/vouch-protocol/vouch/releases: one binary per platform (Linux, macOS and Windows) and a \`SHA256SUMS\` file to check it against
- the container image, \`ghcr.io/vouch-protocol/sidecar\`
- build it from source with \`go-sidecar/build-native.sh\` (Rust, Go and a C compiler)
- or point \`VOUCH_SIDECAR_BIN\` at a binary you already have

When \`vouch sidecar\` finds no binary, it downloads the release binary for your platform and keeps it in \`~/.vouch/bin\`. The download must match the SHA-256 hash the package ships for that release and the release's \`SHA256SUMS\`, and a kept binary is hashed again before each run. One that does not match is deleted, never run. \`VOUCH_SIDECAR_NO_DOWNLOAD=1\` turns the download off.

The Python command \`vouch sidecar ...\` and the TypeScript \`vouch-sidecar-ts\` only find that binary and start it with your flags. They add no server of their own. The clients stay: \`vouch.servers.sidecar.SidecarClient\` in Python and \`SidecarClient\` in TypeScript call a running sidecar.

### What it reads

A policy file. The sidecar does not start without one (\`--policy\`, \`VOUCH_POLICY\`, or \`./vouch-policy.json\`; \`vouch policy init\` writes one).

- \`rules\` must allow the sidecar's own DID the actions it signs, or \`signing.allowAnyAction\` must be true. A sidecar with no rules for its own DID refuses to start.
- \`signing\` sets \`defaultValidity\`, \`maxValidity\`, \`hybrid\` (the post-quantum proof set) and \`consent\` (\`never\`, \`first-use\` or \`always\`).
- \`network\` sets \`allowedOrigins\` (browser origins that may call it, including \`chrome-extension://...\` and \`moz-extension://...\` origins for the browser extension) and \`allowedHosts\`.

\`vouch onboard\` writes \`vouch-policy.json\` for you and prints the command to run, \`vouch sidecar --did <did> --policy vouch-policy.json\`.

The flags that are left: \`--policy\`, \`--host\`, \`--port\`, \`--did\`, \`--key\`, \`--otel-endpoint\`, \`--verbose\` and \`-s\`.

### What it serves

- \`GET /health\`: readiness, the agent DID and the last signature time
- \`GET /did\` and \`GET /.well-known/did.json\`: the sidecar's DID and its DID Document
- \`GET /pubkey\`: the public keys in Multikey form
- \`POST /sign\`: sign an intent and return a Vouch Protocol credential. It takes \`intent\` and, optionally, \`validSeconds\` (a whole number above zero), \`reputationScore\`, \`credentialStatus\` and \`parentCredential\`. Send \`parentCredential\` to sign under a grant: a grant, or a grant chain with the root first. The sidecar checks the intent against the grant the way the SDK does, and an intent outside the grant is a 403. Any other field is a 400 that names it
- \`POST /sign/hybrid\`: the same with the post-quantum proof set
- \`POST /sign/content\`: sign content for the browser extension. It exists only with \`signing.consent\` on

A post-quantum key is not added to an older identity by turning \`signing.hybrid\` on. Run \`vouch init --did <did> --add-post-quantum-key\` first, then set \`signing.hybrid\`.

### Keys

The sidecar signs as the identity \`vouch init\` saved, or as the key \`VOUCH_KEY\` (or \`--key\`) names: a key file, \`keyring:<did>\`, \`kms:aws:<key>\`, \`kms:gcp:<key version>\`, the key inline, or \`ephemeral\`. See Managing DIDs and Keys. Each sidecar process signs as one DID.

### The media server

Media signing has its own small server, \`vouch media serve\` (port 21001). It reads the same policy file and signs with the key \`VOUCH_KEY\` names. See the Command Reference.

### One thing outside the sidecar

Heartbeat session validation runs in its own service, \`vouch validator\`.

### Development and production

Point your client at the sidecar with one environment variable:

\`\`\`bash
export VOUCH_SIDECAR_URL=http://localhost:8877
\`\`\`

The agent code does not change between a laptop and production. What changes is the DID (production agents use a real did:web on your domain) and the key (production loads from KMS).
`,
      },
      {
        id: 'kms-integration',
        title: 'Keys in a cloud KMS',
        summary:
          'How to keep production signing keys in AWS KMS, Google Cloud KMS, or a passphrase-locked identity file.',
        body: `
Ed25519 keys in AWS KMS and Google Cloud KMS sign Vouch Protocol credentials. The private key never leaves the service, and every signature the service returns is checked against the key's public half before it is used. Without \`did\`, a cloud key signs as a \`did:key\` of its public key.

## AWS KMS

Create the key with key spec \`ECC_NIST_EDWARDS25519\` and key usage \`SIGN_VERIFY\`. The caller needs \`kms:Sign\` and \`kms:GetPublicKey\`. Install the extra with \`pip install "vouch-protocol[aws]"\` (it brings boto3).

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

Create the key with purpose \`ASYMMETRIC_SIGN\` and algorithm \`EC_SIGN_ED25519\`, and name a key version (\`.../cryptoKeyVersions/1\`). The caller needs the \`roles/cloudkms.signerVerifier\` role. Install the extra with \`pip install "vouch-protocol[gcp]"\` (it brings google-cloud-kms).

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

Azure Key Vault and Azure Managed HSM do not offer Ed25519 keys, so they cannot sign these credentials. \`backend="azure-kv"\` and \`AzureKeyVaultProvider\` raise \`KMSError\`, which names the alternatives: AWS KMS, Google Cloud KMS, or a passphrase-locked identity file from \`vouch init\`.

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

The sidecar takes the cloud key in \`--key\` or \`VOUCH_KEY\`, written as \`kms:aws:<key>\` or \`kms:gcp:<key version>\` (\`vouch sidecar\` passes both on to the Go binary). It uses the usual AWS credential chain, or Google application default credentials. AWS takes its region from a key ARN, from \`AWS_REGION\` or from the AWS config file, and the sidecar signs with the key ARN the service reports, so moving an alias later cannot swap keys. A \`--did\` that is the did:key of a different key is refused, and each call to the key service is bounded at 10 seconds. When the service refuses to sign or does not answer in time, the sidecar answers 500 "signing failed: the cloud key service did not sign", and its log has the service's error.

A cloud key cannot be combined with \`signing.hybrid\`. A cloud key signs Ed25519 proofs only, so \`/sign/hybrid\` with a cloud key answers 409, and the post-quantum key stays with a saved identity.
`,
      },
      {
        id: 'spiffe-bridge',
        title: 'The SPIFFE bridge',
        summary:
          'Already run SPIFFE or SPIRE? Tie each agent to the workload it runs as, so a credential sent from any other workload is refused.',
        body: `
Many teams already give every workload an identity with SPIFFE. SPIRE, or a service mesh, hands each running service a short-lived certificate (an X.509-SVID) or token (a JWT-SVID), and services check each other with mutual TLS.

That answers one question: which workload is calling me. A Vouch Protocol credential answers another: which agent signed this request, and what did it ask to do.

On its own, each answer leaves a gap. A credential copied off an agent's machine still verifies when someone else sends it. A workload with a valid SVID can still send a credential that belongs to some other agent. The SPIFFE bridge ties the two together, so a server can ask: did this agent sign this request, and is it coming from the workload this agent said it runs as?

## The binding

The agent signs a small credential with its own key, a \`VouchSpiffeBinding\`. It says: "I am this agent DID, and I run as this SPIFFE ID." It holds no secret and no SVID, so it is safe to publish.

Before signing, the SDK checks the SVID: an expired one, one that is not valid yet, one the trust bundle did not sign, or one from the wrong trust domain is refused. So an agent cannot bind itself to an identity it does not hold right now.

A binding lasts one day by default and at most 30 days. SVIDs rotate every hour or so, but the workload they name stays the same, so the binding names the workload and outlives any one SVID.

\`\`\`bash
pip install "vouch-protocol[spiffe]"   # Python 3.10 or later
\`\`\`

\`\`\`python
from vouch.identity import spiffe

svid = spiffe.fetch_svid()                    # X.509-SVID from SPIFFE_ENDPOINT_SOCKET, checked
binding = spiffe.issue_binding(signer, svid)  # for a JWT-SVID: kind="jwt", audience="..."
\`\`\`

## The guard option

A server hands its guard the bindings it accepts. For each call, it also passes the SPIFFE ID of the mTLS peer, read from the peer's verified certificate:

\`\`\`python
from vouch.guard import Guard, Call
from vouch.identity import spiffe

bindings = spiffe.SpiffeBindings([binding], trust_domains=["example.org"])
guard = Guard(policy, spiffe=bindings)

peer = spiffe.peer_spiffe_id(ssl_socket.getpeercert(binary_form=True))
decision = guard.check(credential, Call("read", resource, peer_spiffe_id=peer))
\`\`\`

After the credential verifies, the guard looks for a valid binding, signed by the credential's verified issuer, that names exactly that peer. With none, the call is refused with \`untrusted issuer\` and one fixed detail:

| Detail | Meaning |
|---|---|
| \`no SPIFFE ID from the mTLS peer\` | the call came without a peer identity |
| \`the mTLS peer SPIFFE ID is malformed\` | the peer's ID is not a valid workload SPIFFE ID |
| \`the mTLS peer trust domain is not accepted\` | the peer is outside the trust domains you listed |
| \`no SPIFFE binding for this issuer\` | no binding names this agent |
| \`the SPIFFE binding did not verify\` | this agent's bindings have expired, or a presented one is forged |
| \`the mTLS peer SPIFFE ID does not match the binding\` | the agent is bound, but to another workload |

The option is off unless you give it. A refused call does not use the credential up. \`SpiffeBindings\` verifies every binding when you load it and refuses a forged one straight away. To let callers send their binding with the call, set \`accept_presented=True\` and pass \`Call(spiffe_binding=...)\`; each presented binding is then fully verified on that call. A binding carries the Ed25519 proof alone, so for an issuer whose post-quantum key is pinned, or under \`requirePostQuantum\`, only a binding you loaded counts.

The TLS layer still does its job: it verifies the peer's certificate against the SPIFFE trust bundle. The bridge reads the SPIFFE ID from that certificate and adds the agent check on top.

## In Go

The sidecar's \`spiffe\` package does the same with go-spiffe, and a binding made in Python is byte for byte the one Go makes from the same inputs:

\`\`\`go
facts, err := spiffe.FetchX509(ctx, "", time.Now())
binding, err := spiffe.IssueBinding(did, did+"#key-1", key, facts, spiffe.IssueOptions{})

check, err := spiffe.NewBindings(bindings, spiffe.BindingsOptions{TrustDomains: []string{"example.org"}})
guard, err := loaded.Guard(signer.WithGuardPeerCheck(check))   // loaded: a policy.Load result
peer, err := spiffe.PeerID(tlsConn.ConnectionState(), nil, time.Now())
decision := guard.Check(credential, signer.GuardCall{Action: "read", Resource: r, PeerSpiffeID: peer})
\`\`\`

## Let the adapter read the peer

Instead of passing the peer by hand, you can ask the HTTP guard adapter to read it from the TLS connection. It is off unless you turn it on, and the rules are the same in every language:

- The certificate comes from the TLS connection, never from a header such as \`X-Forwarded-Client-Cert\`.
- The leaf has exactly one URI SAN, a workload SPIFFE ID, is not a CA, and its key usage allows digitalSignature.
- It chains to an authority of the trust domain its own ID names, so a certificate authority of another domain cannot mint IDs for yours. You give the adapter the trust bundle of each domain you accept, and with no bundle it refuses to build.

When a rule fails, the call has no peer identity, and the guard refuses it with \`no SPIFFE ID from the mTLS peer\`.

\`\`\`python
from vouch.guard.fastapi import RouteGuard
from vouch.identity import spiffe

route_guard = RouteGuard(guard, peer_certificate=spiffe.PeerCertificate({"example.org": [ca]}))
\`\`\`

\`\`\`go
reader, err := spiffe.NewPeerReader(spiffe.PeerOptions{TrustDomains: []string{"example.org"}, Bundles: bundles})
call := reader.CallFromRequest(r, signer.GuardCall{Action: "read", Resource: resource})
\`\`\`

\`\`\`ts
const peer = new PeerSpiffe({ bundles: { 'example.org': [ca] } });
await checkRequest(guard, request, { action: 'read', peerCertificate: { socket: req.socket, peer } });
\`\`\`

Go verifies the certificates the client presented against your bundle, so it works with go-spiffe's own mutual TLS server config. Node.js reads the certificate only when \`socket.authorized\` is true. Python reads the ASGI \`tls\` extension, and today uvicorn, Hypercorn, Daphne and Granian do not fill in the client certificate there, so with them the adapter sees no peer and refuses the call. Set the extension from your own TLS layer or a small server hook (\`spiffe.tls_extension_from_ssl_object\` builds it from the connection, with the verified chain on Python 3.13 and later and the leaf alone before that).

## In TypeScript

The TypeScript SDK has the bridge too, with no new dependency. It does not fetch an SVID from the Workload API, because the SPIFFE project does not maintain a Node.js library for that. Your mesh or SPIRE agent hands the workload its certificate, and Node.js checks it during TLS.

\`\`\`ts
import { Guard, SpiffeBindings, issueBinding } from '@vouch-protocol-official/sdk';

const binding = issueBinding({ did, verificationMethod: \`\${did}#key-1\`, privateKey }, 'spiffe://example.org/ns/prod/sa/agent');
const bindings = new SpiffeBindings([binding], { trustDomains: ['example.org'] });
const guard = new Guard(policy, { spiffe: bindings });
\`\`\`

Pass the peer with each call as \`peerSpiffeId\`, or let \`checkRequest\` read it from the socket. A binding made in TypeScript is byte for byte the one Python and Go make from the same inputs. The repository has a runnable example, \`packages/sdk-ts/examples/spiffe-peer-guard.ts\`.

The bridge depends on the SPIFFE side being sound. If an attacker can get a valid SVID for the agent's own workload, the bridge cannot tell them apart from the agent. That is the same limit mutual TLS already has.
`,
      },
      {
        id: 'fenced-run',
        title: 'Fencing an agent with vouch run',
        summary:
          'Start an agent inside a fence the Linux kernel enforces, so it can reach its workspace and never your keys.',
        body: `
## What it does

An agent runs code as you. Left alone, it can read anything you can read, including the private key that signs for it.

\`vouch run\` starts the agent inside a fence that the Linux kernel enforces. The agent can reach its workspace, the system folders a program needs to start, and the paths you list. The kernel refuses opening, writing, renaming and removing any other file, for the agent and for every process it starts.

The Vouch Protocol key store is always outside the fence. The sidecar keeps the key out of the model's context, and the fence keeps it out of the agent's reach on disk.

It needs Linux 5.13 or newer with Landlock enabled. No administrator rights are needed.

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

Before the agent starts, \`VOUCH_*\` environment variables that carry key material are removed, and inherited file handles are closed. A fence that would contain the key store is refused, so \`--workspace ~\` stops with an error.

## What else is refused

A small system call filter refuses what Landlock does not check: changing a file's owner or extended attributes (and io_uring), btrfs and bcachefs subvolume commands, fscrypt key changes, file controls that change a file through a read-only descriptor, System V IPC, POSIX message queues, the kernel keyring, and signal-driven I/O, through which the kernel would signal any process the agent names. 32-bit programs do not run inside the fence.

Each run has a supervisor process of its own that starts the agent and, when the agent ends, stops everything it left running, and only that. Where Linux lets an ordinary user make one, the agent runs in a process-number space (a PID namespace) of its own, so it cannot name \`vouch run\` or any other process of yours; the report says \`processIsolation\`. Either way it cannot change another process's limits, priority or scheduling.

The agent never gets your terminal. Whenever one of its standard streams is a terminal, it gets a terminal of its own that \`vouch run\` owns and closes when the agent ends, so nothing it started can read what you type afterwards; in the background, or with input from elsewhere, it gets output only and \`/dev/null\` for input. Of what it writes, only what draws on the screen reaches you: text, colours, cursor movement, erasing and scrolling, the alternate screen that vim and less use, bracketed paste and links to web addresses (the text a link shows can differ from where it goes, so check the address before opening it). Everything else, such as setting your clipboard or window title or asking the terminal to answer, is removed, and what the agent leaves switched on (the alternate screen, a hidden cursor, colours) is switched back when it ends.

Local services stay closed by default (on x86-64 and 64-bit Arm; on other machines \`vouch run\` asks for \`--allow-local-services\`). The agent makes no Unix sockets other than connected pairs, and none handed in on its standard streams, and \`SSH_AUTH_SOCK\`, \`DBUS_SESSION_BUS_ADDRESS\` and \`GPG_AGENT_INFO\` are removed from its environment, because the session bus or an SSH or GPG agent could act for it outside the fence. \`--allow-local-services\` opens them for an agent you trust with them. On Linux 6.12 and newer the fence also keeps signals inside it.

## What stays open

- The network: the agent can connect to any host and port, including services on this machine that listen on a TCP port.
- The permission bits and times of any file the agent can name, inside the fence or not. Build tools, git and archivers need them.
- What files look like from outside: size, times, owner and link targets of a path the agent names, and the names of files changing in a folder it watches with inotify.
- The workspace's git files. Git runs commands named in a repository's files the next time you use it there, outside the fence. When the agent ends, \`vouch run\` stops any process the agent left running, then says if the agent changed any of them (its git folders, \`.gitmodules\`, and the hooks folder and included files its configuration names in the workspace), and the report lists them as \`gitChanged\`. If the check cannot finish, \`vouch run\` says to treat them as changed.

An environment variable that points outside the fence, such as \`PYTHONPATH\` naming a source checkout, makes the programs that follow it fail there: unset it for the agent, or add the folder with \`--rx\`.

Git reads your \`~/.gitconfig\`, which is outside the fence: set \`GIT_CONFIG_GLOBAL=/dev/null\` for the agent, or add \`--ro ~/.gitconfig\`. Python's \`multiprocessing\` Manager and \`forkserver\` start method need Unix sockets: use \`multiprocessing.set_start_method("fork")\` or \`--allow-local-services\`.

## Toolchains in your home folder

If Python or Node lives outside the system folders, give it read and execute access:

\`\`\`bash
vouch run --rx ~/miniconda3 -- python agent.py
\`\`\`

If the program is outside the fence, \`vouch run\` stops before starting it and names the folder to add.

## Keep a record

\`--report FILE\` writes a JSON record of the fence when the agent starts, and adds the exit code when it ends. Put the file outside every path the agent can write, so the agent cannot change its own record.

## With the sidecar

Run the sidecar outside the fence as usual. The agent calls it to sign, and the key file stays out of the agent's reach.

## Other systems

Where the kernel cannot enforce the fence, \`vouch run\` stops with exit code 125. \`--allow-unfenced\` runs the command anyway, and the report then says \`"fenced": false\`.

## Kernel enforcement from a grant

The fence above is a list the agent applies to itself. A signed grant can add a second layer that the kernel enforces from outside the agent's process tree. A small helper program, \`vouch-ebpf\`, loads the checks.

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

A \`file\` entry covers the path and everything beneath it. A \`connect\` entry allows one host and port. An \`icmp\` entry allows ping to one host. Anything not listed is refused: every file open, create, remove and rename, every outgoing connection, and every packet the agent's sockets send, checked by destination address and port. The agent also cannot signal or trace a process outside its own tree.

## Rules for running with a grant

- \`--grant-issuer DID\` names who must have issued the root grant. It is required. \`--grant-any-issuer\` accepts any issuer, for a grant you signed for that one run.
- A grant file the agent can write to (in the workspace, in a \`--rw\` path, in a path the grant itself lets it write, or behind a symbolic link or bind mount into one of them) is refused, and so is a grant file with a second hard link.
- \`--audit FILE\` writes each allow and deny decision as one line of JSON.
- A grant chain becomes nested control groups. Each grant can only narrow the one above it, and the kernel checks every level.
- \`vouch run\` stops if the kernel cannot enforce both the file and the connection rules, if the agent would run as root, or if a grant has been revoked. \`--kernel-optional\`, \`--allow-privileged-agent\` and \`--grant-offline\` turn those checks off, and the report says so.
- If the helper stops, \`vouch run\` ends the agent's whole process tree at once.

The full guide is [docs/fenced-run.md](https://github.com/vouch-protocol/vouch/blob/main/docs/fenced-run.md).
`,
      },
      {
        id: 'metrics-and-observability',
        title: 'Metrics and observability',
        summary:
          'What Vouch Protocol emits to Prometheus and OpenTelemetry, what a trace never carries, and what is worth alerting on.',
        body: `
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

Mount the exporter on \`/metrics\` of your verifier service.

## OpenTelemetry traces {#opentelemetry}

When an agent's call is refused, the first question is usually "why, and where?" A trace answers that. It shows the sign, the verify and the guard decision as steps of the same request, with the reason for any refusal.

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

The Go sidecar already sends one span per signing request with \`--otel-endpoint\` (or \`OTEL_EXPORTER_OTLP_ENDPOINT\`), with the same attribute names.

| Span | When |
|---|---|
| \`vouch.sign\` | a credential is issued |
| \`vouch.delegate\` | a grant is issued |
| \`vouch.verify\` | a credential is verified |
| \`vouch.guard\` | a guard decides a call (the verify span sits inside it) |
| \`vouch.heartbeat\` | a validator checks one heartbeat (Python) |
| \`vouch.voucher.verify\` | a session voucher is checked |

A span carries what you need to read a decision: \`vouch.operation\`, \`vouch.did\` (for an allowed call), \`vouch.intent.action\`, \`vouch.credential.id\`, \`vouch.proof\`, \`vouch.decision\` (\`allow\` or \`refuse\`), and for a refusal \`vouch.refusal.reason\` and, when it is one of the fixed ones, \`vouch.refusal.detail\`. Each deciding span also gets a \`vouch.decision\` event.

### What a trace never carries

Traces often go to shared systems that keep them for a long time. So a span never carries the call's arguments, the intent's resource, keys, proof values, or anything fetched from the network.

A refusal reason is cut to its fixed words. A DID inside it becomes \`<did>\`, and anything in brackets or after a reason code's colon is dropped, so \`voucher_unverified:no validator key supplied\` becomes \`voucher_unverified\`. An action name that is not plain printable text of at most 160 characters becomes \`<action>\`.

For a refused call, the issuer is left off. Before verification it is only a claim, and anyone can claim anything.

A refusal does not mark the span as an error. Refusing is the protocol working. Only an operation that failed with an exception gets error status.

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

When the guard refuses a credential whose claimed issuer is exactly one of those DIDs, the span carries it as \`vouch.refusal.issuer\`. Any other refused issuer is still left off, so a stranger cannot get their text into your traces by claiming a DID. The match is exact, with no prefixes or patterns. It is off by default, each call to \`enable\` replaces the list, and turning telemetry off forgets it.

The DID is still only a claim, so read the attribute as "a credential claiming to be this partner was refused".

## What to alert on

- The share of \`vouch_verifications_total\` with a failed \`status\` rising over a 5-minute window
- \`vouch_verification_duration_seconds\` p99 exceeding your SLO (typical: 50ms with caching)
- \`vouch_replays_blocked_total\` going up: someone is sending a credential again
- \`vouch_rate_limit_exceeded_total\` going up: a caller is past its limit, or something is looping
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

Every Vouch Protocol package has a version like \`4.3.0\`.

| Change | Example | What it means for you |
| --- | --- | --- |
| Last number | 4.3.0 to 4.3.1 | Bug fixes only. Same features, same output. Take it at once. |
| Middle number | 4.2 to 4.3 | Something new: a flag, a check, or a change in what signatures look like. It can also tighten a security check on purpose. Read the release notes first. |
| First number | 4 to 5 | The everyday parts changed shape: how you sign, verify or name keys. Plan the upgrade and test it. |

## What to read before a middle-number upgrade

The release notes have two lists to check:

- **Changed**: calls that take a new setting. In 4.3, \`build_geoscoped_grant\` needs \`valid_seconds\`, and \`verify_custody_chain\` needs the robot's custody head (or \`history_only=True\`).
- **Security-relevant behaviour**: records that are now refused because they were made the weaker way. In 4.3: a geofenced grant with no end time, a wear history whose newest reading is stale, a chain of custody the robot has not confirmed, and a safety summary without its ledger from an issuer you did not name.

Ordinary credentials, delegation grants and the rest of the protocol work as before.

## Why 4.3 and not 5.0 or 4.2.4

In 4.3 a did:key signer names its key the way the did:key method does, and every proof carries a copy of the document's \`@context\`. That lets other projects' verifiers check Vouch Protocol credentials.

Signed output changed, so it isn't a bug-fix release (4.2.4). Signing, verifying and naming keys work the same way, so it isn't a 5.0 either.

## Each package has its own number

The Python package, the Rust core, the .NET, JVM and Swift wrappers, the TypeScript SDK, the WebAssembly build and the Go sidecar each carry their own version. A release moves all of them together on the middle number. For example, 4.3 shipped as Python 4.3.0, TypeScript SDK 5.3.0 and sidecar 0.7.0.

## How to pin

Pin to the middle number and let bug fixes in:

\`\`\`bash
pip install "vouch-protocol~=4.3.0"
npm install @vouch-protocol-official/sdk@~5.3.0
\`\`\`

\`~=4.3.0\` (pip) accepts 4.3.1, 4.3.2 and later 4.3 releases. \`~5.3.0\` (npm) accepts 5.3.1, 5.3.2 and later 5.3 releases. Both wait for you to choose the next middle number.

## Upgrade verifiers first

Upgrade the services that check credentials before the ones that sign. In 4.3, an ordinary credential from a new signer still verifies on a 4.2 verifier, but pacing records and escrow receipts from a 4.3 signer need a 4.3 verifier.
`,
      },
    ],
  },
  {
    id: 'revocation-and-live-trust',
    title: 'Revocation and live trust',
    aliases: ['state-verifiability'],
    description:
      'Take back one credential or a whole agent, and try it on a live test registry. Then keep trust fresh with heartbeats, which stop working when an agent goes quiet or loses its authority.',
    articles: [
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
signer = Signer(private_key=keys.private_key_jwk, did=keys.did)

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

\`sign_status_list\` takes a few options:

- \`valid_seconds\`: how long the signed list is good for (30 days by default).
- \`valid_from\`: when it starts.
- \`credential_id\`: the list's own id (its URL by default).
- \`post_quantum=True\`: sign the list with both proofs. For a did:key issuer, a credential with only one classical proof then reads \`status_unavailable\`. So use it only when the issuer signs its credentials with both proofs too.

\`vouch.verify\` and \`check_credential_status\` accept the result.

The list must be signed by the same issuer as the credentials, with an \`assertionMethod\` key. Verifiers refuse an unsigned list.

## Verifier flow

Verifiers check \`credentialStatus\` by default. There's nothing extra to call:

\`\`\`python
import vouch

ok, passport = vouch.verify(signed_credential)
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
  credentialStatus: buildStatusListEntry({
    statusListCredential: 'https://issuer.example/status/1',
    statusListIndex: index,
  }),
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
from vouch import Agent
from vouch.identity.fleet import DeviceRegistry, enroll_device, verify_delegated_chain

root = Agent(persist=False)     # your root identity (a did:key)
phone = Agent(persist=False)    # a device, with its own key
registry = DeviceRegistry()

grant = enroll_device(
    root, device_did=phone.did, action="charge", target="api.bank",
    resource="https://api.bank/invoices",
)
registry.enroll(phone.did, grant)

def phone_charges(invoice):
    action = phone.sign(
        action="charge", target="api.bank",
        resource=f"https://api.bank/invoices/{invoice}", parent_credential=grant,
    )
    return verify_delegated_chain(
        [grant, action],
        trusted_roots={root.did: root.public_key_jwk},
        revoked=registry.is_revoked,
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
ok, _ = vouch.verify(
    credential, trusted_roots=[issuer.did], status_fetch=hosted.get, replay_store=False
)
print(ok)   # True

status_list.revoke(index)
hosted[LIST_URL] = issuer.sign_status_list(status_list)
outcome = vouch.verify(
    credential, trusted_roots=[issuer.did], status_fetch=hosted.get, replay_store=False
)
print(outcome[0], outcome.reason)   # False revoked
\`\`\`

## Backends

The registry can keep its list in memory or in Redis (Redis needs \`pip install "vouch-protocol[redis]"\`). To keep it somewhere else, such as a remote HTTP registry or a shared key-value store, write your own class on \`RevocationStoreInterface\`.

\`\`\`python
import redis.asyncio as redis
from vouch.status.registry import RevocationRegistry, RedisRevocationStore

registry = RevocationRegistry(
  local_store=RedisRevocationStore(redis.from_url("redis://prod:6379/1")),
)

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
2. For a did:web DID, the list its domain publishes at \`/.well-known/did-revocations.json\`. It's fetched safely and cached for 300 seconds (\`remote_cache_ttl=\`).

If either can't answer, it raises \`RevocationUnavailable\` and caches nothing. In other words, when in doubt it says no.

Hand the registry to a guard and it runs the same check on every incoming call: \`Guard(policy, revocation_registry=registry)\`. It refuses with \`credential revoked\`, or with \`revocation status unavailable\` when the registry can't answer.

To block a DID in a guard, revoke it. That's the way to do it. The validator service refuses the same way.
`,
      },
      {
        id: 'state-verifiability-quickstart',
        title: 'Heartbeat quickstart',
        summary:
          'Prove an agent is still alive and on track, and only let it act while that proof is fresh.',
        body: `
This guide helps you keep trust in an agent live while it works. Use it when a credential signed this morning isn't enough, and you want proof the agent is still running, in order, right now.

A **heartbeat** is a short signed report the agent sends every minute or so. It says "I'm still here, and here's what I did since last time." A **validator** checks each heartbeat and hands back a **voucher**: a signed note that the agent checked out a moment ago. Trust in the voucher fades over time, so the agent has to keep sending heartbeats to keep acting.

Think of a night guard who clocks in at each post on a round. Miss a post, and the next shift wants to know why.

This runs in the Python SDK.

## Install

\`\`\`bash
pip install "vouch-protocol[validator]"
\`\`\`

The \`[validator]\` extra adds what \`vouch validator\` needs. The library alone installs with \`pip install vouch-protocol\`.

## The whole loop in one process

The agent builds a heartbeat, a validator accepts it, and the validator signs the voucher. Every name below is defined in the snippet.

\`\`\`python
from vouch import Signer, HeartbeatSession, HeartbeatValidator
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.credential import sign_session_voucher
from vouch.heartbeat.voucher import verify_session_voucher
from vouch.heartbeat.trust import compute_trust_at

agent = Signer.from_keypair(generate_did_key_identity())
validator_key = Signer.from_keypair(generate_did_key_identity())

validator = HeartbeatValidator(validator_did=validator_key.did)
session = HeartbeatSession(
    subject_did=agent.did,
    signer=agent,                    # the agent signs every heartbeat
    audience=validator_key.did,      # the validator this heartbeat is meant for
    authority_state=None,            # optional: the signed AuthorityState its authority issued
)
session.record_action(b"submit_claim:HC-001")
session.collector.record_api_call("https://api.example.com/orders", tokens=120)

result = validator.validate(session.build_request().to_dict())
result.ok                            # True
voucher = sign_session_voucher(result.session_voucher, validator_key)

verify_session_voucher(voucher, validator_key.did)   # (True, 'voucher_ok')
compute_trust_at(voucher)                            # about 0.99 just after issue
\`\`\`

\`validator.validate\` returns an unsigned SessionVoucher. The validator signs it with \`sign_session_voucher\`. \`vouch validator\` does that for you.

The validator checks:

- the shape of the request (its schema)
- the agent's signature
- that the heartbeat is meant for this validator (the audience)
- the request time
- the list of actions, against a short fingerprint of them (the action Merkle root and leaf hashes)
- the shape of the behaviour summary
- the canary chain: each heartbeat reveals a secret the one before it promised, so heartbeats can't be skipped or forged out of order
- that interval numbers go up in order

**When a session stops.** A session that misses more than \`max_missed_intervals\` lapses. A broken canary chain locks the session (it "latches"). Either way the session stays refused until an operator resets it, however long the agent keeps resending. Reset it with \`validator.reset_session(did, session_id)\`, or \`POST /reset\` on \`vouch validator\`.

The one exception is an agent the operator hasn't listed. Its latch is let go a day after it happened, or sooner when such latches fill their share of the room.

A lapse is caught only while the validator still keeps the session. A session that stays quiet past the idle time (10 intervals, 10 minutes with the defaults) ends instead. The validator drops it, and the agent's next heartbeat starts a new session with a fresh chain.

**An agent can't vouch for itself.** A verifier refuses a voucher whose issuer is its own subject. It also refuses one whose proof verifies under the agent's own key, whatever DID the proof names. A guard compares the key the caller's credential verifies under. \`verify_session_voucher\` takes that key as \`subject_public_key\` (for a did:key subject, the key is read from its DID).

**Gating calls on a voucher.** A guard reads the voucher from the call (\`Call(session_voucher=...)\`). It checks it against the validators your policy trusts: \`heartbeat.trustedValidators\`, with \`heartbeat.quorum\` for how many must agree.

- A freshness tier with \`requireSession\` set refuses a call with no voucher: \`no live session\`.
- A voucher whose trust has faded below the tier's \`trustThreshold\` is refused: \`trust below threshold\`.

The next sections show it in code.

## Check a voucher, then gate on trust

Check the voucher with the validator's key before you use its trust value. The key can be the validator's did:key DID, as above. Then compare the faded trust with a threshold.

\`\`\`python
from vouch.heartbeat.voucher import verify_session_voucher
from vouch.heartbeat.trust import check_trust_threshold
from vouch.heartbeat.trust import (
    TRUST_THRESHOLD_HIGH_STAKES,
    TRUST_THRESHOLD_MEDIUM_STAKES,
    TRUST_THRESHOLD_LOW_STAKES,
)

def trust_level(voucher, validator_did):
    ok, reason = verify_session_voucher(voucher, validator_did)
    if not ok:
        return "none: " + reason
    for name, threshold in (
        ("high", TRUST_THRESHOLD_HIGH_STAKES),
        ("medium", TRUST_THRESHOLD_MEDIUM_STAKES),
        ("low", TRUST_THRESHOLD_LOW_STAKES),
    ):
        if check_trust_threshold(voucher, threshold):
            return name
    return "none: trust has decayed"

trust_level(voucher, validator_key.did)   # 'high' just after issue
\`\`\`

Each SessionVoucher carries a starting trust (\`initialTrust\`) and a fade rate (\`decayLambda\`). The trust at time \`t\` is:

\`\`\`
trust(t) = initialTrust * exp(-decayLambda * (now - issuedAt_seconds))
\`\`\`

A voucher stays above a threshold for \`ln(initial_trust / threshold) / decay_lambda\` seconds after it's issued. With the defaults (\`initial_trust\` 1.0, \`decay_lambda\` 0.01):

| Threshold | Seconds above it |
|---|---|
| 0.9 | 10.5 |
| 0.75 | 28.8 |
| 0.5 | 69.3 |

Gate an action on the voucher's age at the moment of the action.

For the higher thresholds, shorten the heartbeat interval or lower \`decay_lambda\`. \`HeartbeatValidator(decay_lambda=0.002)\` gives about 144 seconds at 0.75 and 53 seconds at 0.9. \`vouch validator\` runs with the defaults and has no decay flag.

## Submit each heartbeat over HTTP

The agent posts \`request.to_dict()\` to \`POST /heartbeat\`. The answer is \`{"ok": true, "session_voucher": {...}, "reasons": []}\`.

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
from vouch.heartbeat.voucher import verify_session_voucher

URL = "http://127.0.0.1:8088"
validator_did = httpx.get(URL + "/healthz").json()["validator"]
agent = Signer.from_keypair(generate_did_key_identity())
session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=validator_did)

async def submit(request):
    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.post(URL + "/heartbeat", json=request.to_dict())
        resp.raise_for_status()
        return resp.json()           # {"ok": true, "session_voucher": {...}, "reasons": []}

async def main():
    scheduler = HeartbeatScheduler(session=session, interval_seconds=60, submit_callback=submit)
    scheduler.start()
    await asyncio.sleep(5)           # ... the agent does its work ...
    voucher = scheduler.latest_voucher
    print(verify_session_voucher(voucher, validator_did))   # (True, 'voucher_ok')
    await scheduler.stop()

asyncio.run(main())
\`\`\`

The scheduler keeps the voucher from the latest accepted heartbeat in \`scheduler.latest_voucher\`. On each tick it:

1. Moves the canary chain one step on.
2. Adds the actions since the last heartbeat (their Merkle root and leaf hashes).
3. Has the session's \`signer\` sign the request.

**It also names the validator for you.** When the session has no \`audience\`, the scheduler checks the first voucher it gets back. The voucher must name this agent, and its proof must verify under the key of the one validator that issued it. From then on, every heartbeat names that validator. \`learn_audience=False\` turns this off.

- A did:key validator is named after its first answer, because its key comes from its DID.
- A \`did:web\` validator is named only when you pass \`voucher_key_resolver=\`, a function from the validator's DID to its key. Without it, set \`audience\` yourself.
- For a quorum, set \`audience\` to the list of validators yourself.

If that validator later refuses a heartbeat with \`audience_mismatch\`, the scheduler drops the name. It sends the same heartbeat again at the next tick, signed with no audience, so the canary chain stays whole.

Why name the validator at all? A validator refuses a heartbeat that doesn't name it (\`heartbeat.validator.requireAudience\` in the policy file is on by default). So a copy of a heartbeat meant for one validator gets nothing from another.

## If a heartbeat is lost

Send each heartbeat before you build the next one.

If a send fails, or the answer is lost, send \`session.retry_request()\` instead of a new heartbeat. It resends the same heartbeat with a fresh time, so the canary chain stays whole. The scheduler does this for you: after a failed send, it resends the same heartbeat at the next tick.

A few rules about resends:

- The validator answers a resend with the voucher dated from the first time it accepted the heartbeat.
- It answers each resend once. An exact copy of a resend is a replay, and is refused.
- A new heartbeat is never dated before the one sent last.
- Resend at the next tick, not in a tight loop. Each resend is dated at least a second after the one before. So quick resends push the date ahead of the clock, and a quorum member refuses a heartbeat dated more than 2 seconds ahead of its own clock.

If signing fails (say a remote signer times out), the chain stays where it was, and the next tick builds the same interval again.

If a heartbeat was built and never sent, the next one still works. It carries the reveals of the heartbeats before it, and the validator counts the skipped interval as missed.

## Authority state in a voucher

An agent's authority is whoever stands behind it, say the company that runs it. That authority can sign an **AuthorityState**: a short note saying whether the agent is active right now, with a number (the epoch) that goes up each time it changes.

A voucher records authority state only from a signed AuthorityState the validator checked itself. The agent carries the state beside each heartbeat (\`HeartbeatSession(authority_state=...)\`). The heartbeat signs a fingerprint of it, so the state can't be swapped on the way.

The validator trusts a list of authorities, each a DID tied to one key (\`trusted_authorities=\` in Python, \`--trusted-authority DID=KEY\` on \`vouch validator\`). A state counts only when it verifies under the key of the DID it names as its issuer. Then the voucher carries all four of \`authorityStateDigest\`, \`authorityEpoch\`, \`authorityStatus\` and \`authorityIssuer\`, and it ends no later than the state does.

The validator remembers the highest epoch it verified for each issuer and agent, even while the agent is quiet.

- It refuses an older state: \`authority_state_stale\`.
- Once it has seen a state for an agent, it refuses a heartbeat with none, or with an expired one: \`authority_state_missing\`.
- Anyone can hand it a newer state with \`POST /authority-state\`. If the state it holds isn't active, the agent's vouchers are refused.
- \`POST /reset\` with \`{"did": ..., "authority_issuer": "*"}\` (or one issuer's DID) clears the records, and the validator logs it.

A heartbeat may still carry \`authorityEpoch\` as the agent's own claim. That never goes into a voucher. A voucher that carries \`authorityEpoch\` alone (written by an older validator) counts as carrying no epoch.

A verifier checks the state attached to the call itself. Its guard's authority source returns \`AuthorityFacts(state=state, trusted_authorities=[...])\` (see Authority Freshness). It never takes an epoch from a voucher. The guard refuses with \`authority not fresh\` and a note, for example:

- \`authority_state_missing\`
- \`authority_state_digest_mismatch\` (the state isn't the one the voucher records)
- \`authority_issuer_untrusted\`

## Run a validator service

You don't have to write the web handler yourself. \`vouch validator\` runs one validator as a service (it needs \`pip install "vouch-protocol[validator]"\`). Its settings live in the policy file, in the \`heartbeat.validator\` section. Save this as \`vouch-policy.json\`:

\`\`\`json
{
  "version": 1,
  "heartbeat": {
    "validator": { "agents": ["did:web:agent.example.com"] }
  }
}
\`\`\`

Then start it (it finds \`./vouch-policy.json\` on its own, or pass \`--policy FILE\`):

\`\`\`bash
vouch validator --create-identity
\`\`\`

The agent does the calling. At every interval it sends a signed heartbeat (\`POST /heartbeat\`). The validator answers with a short-lived SessionVoucher, signed with its own key. Validators don't poll agents.

These are the command-line flags:

| Flag | Default | Notes |
|---|---|---|
| \`--policy <FILE>\` | \`VOUCH_POLICY\`, else \`./vouch-policy.json\` | The policy file. \`vouch policy check\` tells you if it is right |
| \`--did\` | the only saved identity | Picks the validator's own identity from the keystore, as the sidecar does |
| \`--key <file>\` | the keystore | Uses a key file instead (the one Multikey format, see "Pointing a service at a key" in Managing DIDs and Keys) |
| \`--create-identity\` | off | Makes a did:key identity, only when the keystore holds no identity file at all. It is saved locked when \`VOUCH_KEY_PASSPHRASE\` is set |
| \`--dev\` | off | Uses a throwaway key. Needs \`--did\`, as in \`--dev --did did:web:localhost\` |
| \`--host\` | 127.0.0.1 | Address to listen on. Also \`VOUCH_VALIDATOR_HOST\`. On this machine only, the validator answers requests whose Host names this machine |
| \`--port\` | 8088 | HTTP listen port. Also \`VOUCH_VALIDATOR_PORT\` |
| \`--data-dir <DIR>\` | \`~/.vouch/validator\` | Where revocations, session lineage (chain heads, freezes and their proofs) and authority records are saved. Each validator needs its own folder. At start it refuses a folder another running validator holds, one other users can change or that belongs to another user, and one it can't write to. Keep it on a local disk: the folder lock doesn't hold on a network share, and a folder that can't be locked at all is refused with its own reason. The owner and permission checks run on POSIX systems (Linux, macOS) only. Also \`VOUCH_VALIDATOR_DATA_DIR\` |
| \`--trusted-authority <DID=KEY>\` | none | An authority whose AuthorityState the validator takes, as DID=Multikey, or a did:key DID alone. Repeat for each. Give every quorum member the same list |
| \`--max-authority-state-seconds\` | 3600 | The longest lifetime of an AuthorityState the validator takes |
| \`--session-lineage\` | report | \`off\`, \`report\` or \`enforce\` (see Session lineage below). \`report\` records and reports, refusing nothing |
| \`--lapse-requires-reset\` | off | Refuse a new session that follows a lapsed one until \`POST /reset\` clears the lapsed session |

The policy file's \`heartbeat.validator\` section holds the rest:

| Setting | Default | Notes |
|---|---|---|
| \`agents\` | none | The agents the validator accepts, as \`did:key\` or \`did:web\` DIDs. Write a \`did:web\` host that is not plain ASCII in its punycode form (\`xn--...\`). A \`did:web\` agent's key is fetched from its DID document over HTTPS only when that agent is listed. With none listed, the validator accepts \`did:key\` agents only, and on an address other machines can reach it refuses to start unless \`acceptAnyDidKey\` is true |
| \`acceptAnyDidKey\` | false | Accept heartbeats from any did:key agent, also on an address other machines can reach |
| \`interval\` | 60s | How often the agent is expected to send a heartbeat |
| \`maxMissed\` | 2 | Intervals that may be missed before a session lapses. Agents set \`earlier_reveals\` at least this high |
| \`voucherValidity\` | 2m | How long each SessionVoucher lasts. Must be at least \`interval\` |
| \`requireAudience\` | true | Refuse a heartbeat that does not name this validator in its signed \`audience\` field. A heartbeat that names another validator is always refused. The scheduler names a did:key validator after its first answer, and any other validator only with \`voucher_key_resolver\` |
| \`quorumMembers\` | none | Quorum mode: all the validators of the quorum, this one included (see Validator Quorum below) |
| \`initialTrust\`, \`decayLambda\` | 1.0, 0.01 | The trust a fresh voucher starts at and how fast it decays |
| \`maxTtl\`, \`scope\`, \`maxRequestAge\`, \`requireActionLeafHashes\` | | Further limits on vouchers and requests (see the policy JSON Schema) |

The policy's \`network.allowedHosts\` lists the Host names the validator serves, for example the public name a TLS proxy passes on.

A locked identity opens only with \`VOUCH_KEY_PASSPHRASE\`. The validator never asks for a passphrase.

The validator speaks plain HTTP. For any network use, put a TLS proxy in front of it, and name the proxy's public host in \`network.allowedHosts\`.

### Other endpoints

| Endpoint | What it does |
|---|---|
| \`GET /sessions/{did}/{session_id}\` | The state of one session |
| \`GET /vouchers/{did}/{session_id}\` | The session's current voucher |
| \`GET /healthz\` | Names the validator's own DID, and shows \`max_missed\` and \`session_lineage\` |
| \`GET /lineage/{did}\` | The agent's chain head here, for an agent that lost its lineage file |
| \`GET /equivocations/{did}\` | The proofs that froze an agent: they publish two signed heartbeats of the agent |
| \`POST /authority-state\` | A newer AuthorityState, from anyone. 8 KiB at most, rate limited |
| \`POST /revoke\` | Revokes an agent. Works only when \`VOUCH_VALIDATOR_REVOKE_TOKEN\` is set, and the caller sends \`Authorization: Bearer <token>\` |
| \`POST /reset\` | Same token. Clears a session or records a new key (below) |

A revocation that holds but couldn't be saved in the data directory answers 503 with \`revoked_not_saved\`. Fix the folder and revoke again.

\`POST /reset\` with \`{"did": ..., "session_id": ...}\` clears that session, including a lapse or a broken chain. The agent's next heartbeat starts a fresh chain.

\`POST /reset\` with \`{"did": ..., "new_key": <Multikey>}\` records a key change after a freeze. Openings signed with the new key start a new chain, and the old key stays frozen.

A session stops being active once its voucher has expired, it has lapsed, its canary chain broke, or the DID was revoked. Then \`GET /sessions/...\` reports \`has_active_voucher\` as false (with \`lapsed\` or \`canary_broken\`), and \`GET /vouchers/...\` answers 404.

The two GET endpoints need no credential. If session status is sensitive, keep the validator on a network you trust.

### Limits

The validator keeps its limits small:

- Request bodies up to 1 MiB, with at most 10,000 action leaf hashes.
- At most 100 sessions per agent.
- An idle session is kept for at least 10 intervals, and long enough that an old heartbeat can't be replayed into it. Then it's forgotten (10 minutes with the defaults).

A lapsed or broken session is never forgotten that way. For a listed agent, it waits for \`POST /reset\`. For an agent that isn't listed, it's let go a day after it latched, or sooner when such latches fill their share (below).

### Sharing room on an open validator

An open validator (\`acceptAnyDidKey\`) shares its room between agents:

- Each did:key agent that isn't listed may hold 10 sessions.
- When the validator is full, a new session takes the place of the oldest quiet session of an unlisted agent (one quiet long enough to lapse).
- Lapsed or broken sessions of unlisted agents may take at most a quarter of the room. When that share is full, the oldest of them is let go first.
- A listed agent's latch is never let go that way, so letting sessions lapse can't fill the validator. Listed agents are never locked out.

Someone who makes enough did:keys can still crowd out other unlisted agents by keeping their sessions busy, for as long as they keep at it. So name your agents in \`heartbeat.validator.agents\` wherever you can.

### What a restart does

Sessions are kept in memory. After a restart the validator has no session state. So the next heartbeat from each agent starts a fresh session, and its canary chain begins again from there.

Revocations made with \`POST /revoke\` are saved in the data directory (\`revocations.json\`), and still apply after a restart.

Each validator keeps its own sessions and its own revocations. Replicas don't share them, so send a revocation to every replica. Give each validator its own data directory: one that another running validator holds is refused at start.

### Local trial

Give the validator and the agent separate home folders, so they don't share one keystore:

\`\`\`bash
pip install "vouch-protocol[validator]"
mkdir -p ~/trial/validator ~/trial/agent
cd ~/trial/validator
echo '{"version": 1, "heartbeat": {"validator": {"acceptAnyDidKey": true}}}' > vouch-policy.json
HOME=~/trial/validator vouch validator --create-identity
\`\`\`

Run the agent from the HTTP snippet above in a second terminal, with \`HOME=~/trial/agent python agent.py\`.

That agent makes a did:key identity in code, so nothing is hosted. A did:key agent works with no DID document. A \`did:web:localhost\` agent never resolves on one machine, so use did:key for a trial.

\`acceptAnyDidKey\` lets any did:key agent in. To accept one agent only, list its did:key in \`heartbeat.validator.agents\` instead.

\`--dev\` runs with a throwaway validator key and needs a DID: \`vouch validator --dev --did did:web:localhost\`.

There's a container image, \`ghcr.io/vouch-protocol/heartbeat\`. It keeps its key in \`/data\` and runs as a non-root user. Mount your policy file beside it:

\`\`\`bash
docker run -p 8088:8088 -v vouch-heartbeat:/data \\
  -v "$PWD/vouch-policy.json:/data/vouch-policy.json:ro" \\
  ghcr.io/vouch-protocol/heartbeat:latest \\
  --host 0.0.0.0 --create-identity --policy /data/vouch-policy.json
\`\`\`

\`vouch onboard\` writes a \`vouch-heartbeat.yaml\`. It's a Kubernetes Service and StatefulSet: one validator per pod, each with its own key on its own volume and its own address (\`vouch-heartbeat-0.vouch-heartbeat:8088\`, and so on).

For the Regulated tier it runs three validators, and each returns its own voucher. A verifier can require current vouchers from at least 2 of the 3. It checks each one with \`vouch.heartbeat.voucher.verify_session_voucher\` and that validator's key.

Each validator's DID is on its \`GET /healthz\`. For a did:key validator the DID is the key, so \`verify_session_voucher(voucher, validator_did)\` is enough.

One voucher that several validators co-signed is checked with \`verify_session_voucher_quorum\` (see Validator Quorum below). Started in quorum mode (\`heartbeat.validator.quorumMembers\` naming all three), the three issue the same voucher. So the copies they sign combine into one quorum check.

## Validator Quorum (M-of-N)

With one validator, if it goes down or goes wrong, everything rides on it. So a regulated setup uses several validators, each checking something different. Think of a bank vault that needs two of three keyholders to open.

Each validator that approves signs the voucher with its own key. The verifier counts a validator only when its own proof checks out.

\`\`\`python
from vouch import Signer, HeartbeatSession, HeartbeatValidator
from vouch.heartbeat.quorum import (HeartbeatQuorum, QuorumValidator,
                                    ROLE_POLICY, ROLE_BEHAVIORAL, ROLE_BUDGET)
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.credential import sign_session_voucher
from vouch.heartbeat.voucher import verify_session_voucher_quorum

agent = Signer.from_keypair(generate_did_key_identity())
keys = {r: Signer.from_keypair(generate_did_key_identity()) for r in ("policy", "behavioral", "budget")}

def make(role):
    return HeartbeatValidator(validator_did=keys[role].did)

quorum = HeartbeatQuorum(
    validators=[
        QuorumValidator(validator=make("policy"), role=ROLE_POLICY),
        QuorumValidator(validator=make("behavioral"), role=ROLE_BEHAVIORAL),
        QuorumValidator(validator=make("budget"), role=ROLE_BUDGET),
    ],
    threshold=2,  # 2-of-3
)

session = HeartbeatSession(subject_did=agent.did, signer=agent,
                           audience=[k.did for k in keys.values()])
result = quorum.validate(session.build_request().to_dict())
result.ok                      # True; result.session_voucher lists all approving DIDs as issuers

voucher = result.session_voucher
for k in keys.values():        # each validator adds its own proof
    voucher = sign_session_voucher(voucher, k, co_sign=True)

expected = [k.did for k in keys.values()]            # the validators you trust: did:key DIDs
verify_session_voucher_quorum(voucher, expected, 2)  # (True, 'voucher_ok')
\`\`\`

\`verify_session_voucher_quorum(voucher, validators, threshold)\` returns \`(True, 'voucher_ok')\` when at least \`threshold\` of the expected validators signed. With fewer, it returns \`voucher_quorum_not_met:1<2\`. One key counts for one validator only.

A guard makes the same check from the policy. List the validators in \`heartbeat.trustedValidators\`, and set \`heartbeat.quorum\` to the number that must agree.

### Validators run apart (quorum mode)

\`HeartbeatQuorum\` runs every validator in one process. When each validator runs on its own, under its own operator and key, use quorum mode.

Give every validator the same list of quorum members and the same settings. Each one then builds exactly the same voucher for a heartbeat, on its own:

- the \`id\` comes from the heartbeat's content and the member list
- \`validFrom\` is the heartbeat's \`issued_at\`
- the issuer is the whole list

Each signs its copy with its own key, and the verifier combines the copies. Nothing passes between the validators.

\`\`\`python
from vouch import Signer, HeartbeatSession, HeartbeatValidator
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.credential import sign_session_voucher
from vouch.heartbeat.voucher import verify_session_voucher_quorum

agent, a, b, c = (Signer.from_keypair(generate_did_key_identity()) for _ in range(4))
members = [a.did, b.did, c.did]
va = HeartbeatValidator(validator_did=a.did, quorum_members=members)   # run by operator A
vc = HeartbeatValidator(validator_did=c.did, quorum_members=members)   # run by operator C

session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
heartbeat = session.build_request().to_dict()       # sent to every validator
copies = [sign_session_voucher(va.validate(heartbeat).session_voucher, a),
          sign_session_voucher(vc.validate(heartbeat).session_voucher, c)]

verify_session_voucher_quorum(copies, members, 2)   # (True, 'voucher_ok'): 2 of 3
\`\`\`

With \`vouch validator\`, give each one a policy whose \`heartbeat.validator.quorumMembers\` names every member. Give them all the same \`interval\`, \`maxMissed\` and \`voucherValidity\`. Each one's \`GET /healthz\` lists the members.

Copies that differ are refused with \`voucher_copies_differ\`. That happens when validators are set up differently, or when one saw the first send of a heartbeat and another only saw a resend. The next heartbeat agrees again.

Keep the clocks of the agents and the validators in sync. The heartbeat's time becomes the voucher's start (a resend carries a fresh time). So each member refuses a heartbeat dated more than 2 seconds after its own clock, or more than 15 seconds before it.

Upgrade every member of a quorum together, so they all read a heartbeat the same way.

**Sending to every member.** The agent sends every heartbeat to every member. With the scheduler, your callback does the sending. It returns one answer per member, in the same order every time, with an exception standing in for a member it couldn't reach.

Return a refusal's body too (a 4xx answer with \`"ok": false\`), so the scheduler sees its reasons. Raise on any other error answer. An answer counts as an acceptance only when it carries a voucher. Anything else (an error page, say) counts as no answer from that member:

\`\`\`python
URLS = ["https://a.example", "https://b.example", "https://c.example"]

async def submit(request):
    async with httpx.AsyncClient(timeout=5.0) as client:
        async def one(url):
            resp = await client.post(url + "/heartbeat", json=request.to_dict())
            body = resp.json()
            if resp.status_code >= 400 and not (isinstance(body, dict) and body.get("ok") is False):
                resp.raise_for_status()   # not a validator's answer
            return body                   # a voucher, or a refusal with its reasons
        return await asyncio.gather(*(one(u) for u in URLS), return_exceptions=True)
\`\`\`

**What the scheduler does with the answers.**

- It moves on to a new heartbeat when at least one member accepted, and resends only when none did.
- Set \`quorum_threshold\` to the number of copies your verifiers ask for (the default is a majority, 2 of 3). When fewer members accept a heartbeat, \`beat_once\` raises \`HeartbeatQuorumNotMet\`.
- A member that missed a heartbeat takes the next one, using the earlier reveals it carries (see Canary Commitments).
- When a member answers that the session lapsed, the scheduler starts a new session, and its next heartbeat opens it at every member.
- It does the same when one member has refused more than \`max_missed_intervals\` heartbeats in a row (default 2). Out-of-order and broken-chain answers don't count toward that.

**A broken chain is different.** It means a second copy of the agent's key is sending heartbeats in this session. So the scheduler never hides it behind a new session.

- When a member's answer shows a heartbeat signed with the agent's key that the agent never signed, it raises \`HeartbeatChainBroken\` (and calls \`on_failure\`) at once.
- A broken-chain answer it can't check that way raises a plain \`HeartbeatError\` naming the member. It does that when the same member says so on two heartbeats in a row, or at once when the members still accepting are fewer than \`quorum_threshold\`.
- A member that answers \`stale_interval_index\` on two heartbeats in a row holds a later heartbeat of this session than the one sent. Either another copy of the key is ahead of this one, or this copy was restored from an older snapshot. That's reported the same way.
- A member that gave no answer in between keeps what it said last.

Find out which copy is genuine before you start a new session. If you'd rather start a new session anyway, set \`restart_on_broken_chain=True\`.

\`scheduler.latest_vouchers\` holds the copies from the latest accepted heartbeat, ready for \`verify_session_voucher_quorum\`.

**Combining the validators' trust values.** By default the quorum takes the most careful answer:

- \`initial_trust\`: the lowest of the approvers' values
- \`decay_lambda\`: the highest, so trust fades fastest
- \`scope\`: only what ALL approvers allow

You can change how they're combined with \`QuorumPolicy\`:

\`\`\`python
from vouch.heartbeat.quorum import QuorumPolicy

def avg(values):
    return sum(values) / len(values)

policy = QuorumPolicy(initial_trust_aggregator=avg)
quorum = HeartbeatQuorum(validators=[...], threshold=2, policy=policy)
\`\`\`

You can also give some validators more say than others (weighted voting):

\`\`\`python
v1 = QuorumValidator(validator=senior, weight=2.0)
v2 = QuorumValidator(validator=junior, weight=1.0)
quorum = HeartbeatQuorum(validators=[v1, v2], threshold=2)
# senior alone meets threshold 2; junior alone doesn't
\`\`\`

## Session lineage: one live session per agent

This part stops two copies of one agent from running at once under the same key. Think of a ticket that's stamped each time it's used: if two people show up with the same ticket, the stamps give it away.

Each new session names the one it follows:

- The first heartbeat of a session (its **opening**) carries \`"predecessor": {"session": "<previous session id>"}\` inside the signed body. \`start_new_session\` sets it for you.
- An agent's very first session names \`"genesis"\`. Only an agent whose lineage store was made together with its key (\`AgentLineageStore(did, create=True)\`) sends that.
- A session with no lineage store names nothing.

A validator keeps one **chain head** per agent: the session it opened last. Here's how it treats a new opening:

- A validator that has never seen the agent takes any predecessor.
- Sending an opening again is a resend, never a conflict.
- A new session that names the head replaces it. The old session is refused from then on (\`session_superseded\`). The scheduler reports that (\`HeartbeatSessionSuperseded\`) and opens a new session naming its own last one.
- A lapsed head may be followed, since a lapse is no sign of a copy. \`--lapse-requires-reset\` asks for an operator's reset first.
- A session that names something else, \`"genesis"\` included, is refused (\`predecessor_mismatch\`). The exception is when it carries the earlier openings (\`lineage\`, up to 4) that link the head to it.
- A session that names nothing is refused in enforce mode (\`lineage_required\`).

Both refusals carry the head (\`lineage_head\`: its session and its signed opening). The scheduler sends the earlier openings along, on every resend too, so a validator that missed some sessions catches up.

### When a key is held twice

Two openings signed with the agent's key that name the same session, in two different sessions, prove the key is held twice. The validator freezes the agent for that key (\`agent_frozen\`), and shows both openings as proof.

- Anyone can check the proof with \`vouch.heartbeat.lineage.verify_equivocation_proof(proof, public_key)\`.
- A guard whose authority source returns \`AuthorityFacts(equivocations=[proof])\` refuses that agent.

Some things never count as proof:

- Two heartbeats of one session. The next interval, a copy without its audience and a resend are all fine.
- Two openings that both name \`"genesis"\`. That's what an honest agent sends when it starts again without its lineage file.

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

An agent that loses its file isn't frozen for it. Its next session names nothing, the validator answers with its head, and the scheduler opens a session that follows that head. (\`session.follow(session_id)\` with the head from \`GET /lineage/{did}\` does the same by hand.)

If the head's opening is signed with the agent's key but isn't one the agent signed, the scheduler raises \`HeartbeatKeyCopySuspected\` instead. Another holder of the key got to that validator first, so rotate the key.

### Report or enforce

\`vouch validator --session-lineage\` is \`report\` by default in this release. It records heads and reports what it would refuse (\`warnings\` in the answer), and refuses nothing. Switch to \`enforce\` once your agents keep a lineage store.

Each running copy of an agent needs a DID of its own. \`vouch.delegation.replica.issue_replica_identity(parent, ...)\` makes one, with a grant it can't hand on.

A quorum catches a key held twice only when its threshold is more than half of its members.

## Canary commitments: catch a broken chain

Every heartbeat promises a fresh secret by sending its hash (a commitment). The next heartbeat reveals that secret, and anyone can hash it to check it matches.

A heartbeat that doesn't reveal the secret promised in the last accepted one is refused. The chain then stays broken until the session is reset (\`CanaryVerifier.reset\`, or \`reset_session\` on the validator). A later heartbeat with the right reveal doesn't repair it.

The chain is kept per session. Two different problems are caught two different ways:

- A heartbeat that never arrives is caught by the validator's missed-interval limit (\`heartbeat.validator.maxMissed\`), which lapses the session.
- A heartbeat that arrives with the wrong reveal is caught by the chain.

### Earlier reveals

Each heartbeat also repeats the reveals of the two heartbeats before it (\`canaryEarlierReveals\`). \`HeartbeatSession(earlier_reveals=...)\` sets how many, up to 16. They were already sent in earlier heartbeats, so this gives nothing new away.

A validator that missed a heartbeat, because it was down or the send to it failed, checks the chain with them at the next heartbeat. It counts the skipped intervals as missed. Missing more than \`heartbeat.validator.maxMissed\` still lapses the session.

Set \`earlier_reveals\` at least as high as the validator's \`heartbeat.validator.maxMissed\` (its \`GET /healthz\` shows it as \`max_missed\`). If a validator missed more heartbeats than the agent sends earlier reveals, it can't check the chain, so it lapses the session (\`missed_heartbeats_unverifiable\`).

### Two heartbeats for one interval

Two different heartbeats for one interval break the chain too.

An honest agent resends a heartbeat with the same content. The scheduler may sign a resend again without its audience, and that still counts as the same heartbeat. So a second heartbeat with different content, for the interval a validator accepted last, means two chains in one session. A second copy of the agent's key is sending heartbeats.

A heartbeat for an older interval, dated after the newest one the validator accepted, breaks the chain as well. An agent never dates a heartbeat before one it already sent, and only a holder of its key can date one. So this catches a copy that fell behind, such as a machine restored from an older snapshot.

Any other older heartbeat, a replay included, is refused only as out of order (\`stale_interval_index\`).

### Evidence

A validator holding a broken chain answers with the heartbeats that broke it (\`evidence\`: the one it accepted last and the one that conflicted with it, each kept when it's 4 KiB or less).

The scheduler checks them. It raises \`HeartbeatChainBroken\` only when one of them verifies under the agent's own key and is a heartbeat the agent never signed. An answer it can't check that way raises a plain \`HeartbeatError\` that names the validator.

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

Each secret is a fresh random value, and the commitment is its hash. A validator keeps one short string per session. With the default in-memory store, a validator restart starts every chain again from the agent's next heartbeat.

## Going further

- The heartbeat data formats are the same in every language. The scheduler and validator shown here run in Python.
- Sessions are kept in \`MemoryHeartbeatStore\` by default. To keep them elsewhere, write a store on \`HeartbeatStoreInterface\` (\`get\`, \`put\`, \`delete\`, \`known_sessions\`).
- Behaviour drift is scored with \`mean_drift_scorer\`, \`max_drift_scorer\` or \`ewma_drift_scorer\`. Subclass \`BehavioralCollector\` to add your own.
- Heartbeats, SessionVouchers and AuthorityState credentials carry an Ed25519 proof.
- The \`heartbeat\` section of the policy file also sets how a client sends heartbeats (\`heartbeat.client.validator\`, \`interval\`).

For the full design, see [PAD-016](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-016-dynamic-credential-renewal.md) for the Heartbeat Protocol and [PAD-022](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-022-swarm-limits-protocol.md) for the rate-limiting companion.
`,
      },
      {
        id: 'authority-freshness',
        title: 'Authority freshness',
        summary:
          'Refuse an action the moment the authority behind an agent changes its mind, even if the voucher is still fresh.',
        body: `
This guide helps you stop an agent the instant whoever stands behind it suspends it. Use it for actions where a few seconds of delay could cost real money or cause real harm.

Fading trust answers one question: how long ago was this voucher issued? Authority Freshness adds two more:

- What state is the authority in right now?
- How much does this action cost if you get it wrong?

\`\`\`
freshness(action) = f(elapsed time, authority state version, consequence)
\`\`\`

Here's the case it's built for. A treasury agent's mandate is suspended for fraud, one second after it got a perfectly good voucher. Trust on that voucher has barely faded. So if you only look at time, the transfer goes through.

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

The voucher records the state the validator checked (see Authority state in a voucher). The verifier gets the authority's current counter and status from a signed state it has checked itself. It keeps the highest counter it has seen per authority.

Name the authorities you trust, each a DID tied to one key. A state counts only when it verifies under the key of the DID it names as its issuer, for the assertion purpose:

\`\`\`python
from vouch.status.authority import verify_authority_state

ok, passport = verify_authority_state(state, trusted_authorities={authority.did: authority.get_public_key_multikey()})
if ok:
    last_seen_epoch = passport.authority_epoch   # 6
    current_status = passport.status             # "suspended"
\`\`\`

## Step 3 - Gate the action on its consequence tier

A tier says how much an action matters. The tiers are \`routine\`, \`sensitive\` and \`critical\`, the same words Vouch Protocol uses for how stale a revocation check may be. So you only learn one set of words.

| Tier | What it does |
|------|--------------|
| \`routine\` | Fading trust only. Authority Freshness adds nothing. |
| \`sensitive\` | Refuse a voucher made under a counter lower than the highest one seen. Checked locally. |
| \`critical\` | The same counter rule, plus a live M-of-N co-sign read at the moment of the action. |

The gate is part of the guard engine. Here's how it fits together:

- The tiers live in the policy file (\`freshness.tiers\`), and each call names the tier it's made under.
- Each tier sets a trust threshold, whether a live session is required, and what the authority check demands (\`authority.enforceEpoch\`, \`authority.requireLiveCosign\`).
- The validators you trust go in \`heartbeat.trustedValidators\`.
- What the verifier knows about the authority right now comes from an authority source you give the guard: a function that returns \`AuthorityFacts\`.

You get one decision back:

\`\`\`python
from vouch import Agent, Signer, Guard, Call, HeartbeatSession, HeartbeatValidator
from vouch.guard import AuthorityFacts
from vouch.credential import sign_session_voucher
from vouch.keys import generate_identity
from vouch.status.authority import sign_authority_state

agent = Agent(persist=False)
validator_key = Signer.from_keypair(generate_identity())
authority = Signer.from_keypair(generate_identity())

# The authority issues the agent's state at epoch 5. The agent carries it in its
# heartbeats; the validator trusts the authority and records it in the voucher.
state5 = sign_authority_state(authority, authority_epoch=5, subject_did=agent.did)
validator = HeartbeatValidator(validator_did=validator_key.did,
                               trusted_authorities=[authority.did])
session = HeartbeatSession(
    subject_did=agent.did, signer=agent.signer, audience=validator_key.did, authority_state=state5
)
result = validator.validate(session.build_request().to_dict())
voucher = sign_session_voucher(result.session_voucher, validator_key)

RESOURCE = "https://pay.example.com/transfer"
policy = {
    "version": 1,
    "target": "invoice:42",
    "trust": {"issuers": [agent.did]},
    "rules": [{"did": agent.did, "allow": [{"action": "transfer", "resource": RESOURCE}]}],
    "heartbeat": {"trustedValidators": [validator_key.did]},
}

def authority_now(issuer, voucher):
    # What this verifier knows right now: the authority has moved on to epoch 6.
    return AuthorityFacts(last_seen_epoch=6, current_status="active")

guard = Guard(policy, authority_source=authority_now)
credential = agent.sign(action="transfer", target="invoice:42", resource=RESOURCE)
decision = guard.check(
    credential,
    Call(action="transfer", resource=RESOURCE, tier="sensitive", session_voucher=voucher),
)

decision.allowed   # False
decision.reason    # "authority not fresh"
decision.note      # "authority_epoch_stale:seen=6,voucher=5"
\`\`\`

When the checked status isn't \`active\`, the check fails with \`authority_status_not_active:status=suspended\` (or whatever status the authority published).

Whenever you rely on authority freshness, give the guard \`current_status\` and \`last_seen_epoch\` from the checked state.

To work from the state attached to the call instead, return \`AuthorityFacts(state=state, trusted_authorities=[authority.did])\`. The state must verify under a trusted authority, and its fingerprint must match the voucher's \`authorityStateDigest\`.

The same credential passes a guard once. A second check of it is refused with \`credential already used\`. Sign a fresh credential for each call.

A few more details:

- \`routine\` is the default tier.
- The guard also checks the voucher's proof, validity window and subject before it uses the trust value.
- The threshold follows the tier unless the policy changes it: 0.5 for \`routine\`, 0.75 for \`sensitive\`, 0.9 for \`critical\`.
- Without an attached state, the voucher's counter counts only when the voucher records a checked state (all four authority fields). An \`authorityEpoch\` alone is the agent's own claim, and counts as no counter.

To require a live session on a tier, set it in the policy: \`"freshness": {"tiers": {"sensitive": {"requireSession": true}}}\`. A call that carries no voucher is then refused with \`no live session\`.

To use the gate on its own, without the identity and trust checks, call it directly:

\`\`\`python
from vouch.status.authority import evaluate_authority_freshness

v = evaluate_authority_freshness(
    tier="sensitive",
    voucher_epoch=5,
    last_seen_epoch=6,
)
v.allow   # False
v.reason  # "authority_epoch_stale:seen=6,voucher=5"
\`\`\`

An unknown tier is treated as \`critical\`. A missing counter on either side is refused: \`authority_epoch_unknown:voucher=?,seen=9\`.

Epochs are whole numbers from 0 to 2^53 - 1. A guard refuses a voucher epoch outside that range with \`authority_epoch_unknown\`. The functions that evaluate freshness directly refuse it with an error: \`ValueError\` in Python, \`RangeError\` in TypeScript, an error return in Go, and a \`Result\` in Rust.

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
from vouch import Agent, Signer, Guard, Call, HeartbeatSession, HeartbeatValidator
from vouch.guard import AuthorityFacts
from vouch.keys import generate_identity
from vouch.status.authority import build_live_authority_cosign, verify_live_authority_cosign
from vouch.credential import sign_session_voucher

agent = Agent(persist=False)
validator_key = Signer.from_keypair(generate_identity())
validator = HeartbeatValidator(validator_did=validator_key.did)
session = HeartbeatSession(subject_did=agent.did, signer=agent.signer,
                           audience=validator_key.did, authority_epoch=6)
voucher = sign_session_voucher(validator.validate(session.build_request().to_dict()).session_voucher, validator_key)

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
    "trust": {"issuers": [agent.did]},
    "rules": [{"did": agent.did, "allow": [{"action": "transfer", "resource": RESOURCE}]}],
    "heartbeat": {"trustedValidators": [validator_key.did]},
}
guard = Guard(policy, authority_source=lambda issuer, voucher: AuthorityFacts(
    voucher_epoch=6, last_seen_epoch=6, current_status="active", live_cosign_ok=res.ok))

credential = agent.sign(action="transfer", target="invoice:42", resource=RESOURCE)
decision = guard.check(
    credential,
    Call(action="transfer", resource=RESOURCE, tier="critical", session_voucher=voucher),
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

See [the Authority Freshness design note](https://github.com/vouch-protocol/vouch/blob/main/docs/authority-freshness.md) for the full write-up, and try it as the verifier in the [authority freshness demo](/demos/#authority-freshness).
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
          'Keep a log nobody can quietly edit, and spot it when someone cuts entries off the end.',
        body: `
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
key = signer.get_public_key_multikey()
path = os.path.join(tempfile.mkdtemp(), "audit.jsonl")

trail = AuditTrail(path)
trail.append("payment.approved", actor=signer.did, resource="invoice:42", decision="allow")
trail.append("payment.approved", actor=signer.did, resource="invoice:43", decision="allow")

trail = AuditTrail(path)                  # reopening verifies the file and continues from its head
trail.append("payment.denied", actor=signer.did, resource="invoice:44", decision="deny")
print(len(trail), trail.verify())         # 3 (True, None)

head = signed_head(trail, signer)         # store this where the writer cannot edit it
export = signed_export(trail, signer)
print(verify_export(export, key))         # (True, [])

# Someone cuts the last entry off the file.
lines = open(path).read().splitlines()
open(path, "w").write("\\n".join(lines[:-1]) + "\\n")

print(load_trail(path).verify())                                            # (True, None)
print(verify_against_head(load_trail(path).entries, head, key))             # (False, ['truncated'])
\`\`\`

What to know:

- **Reopening.** Opening a path that already holds a trail checks it and carries on from its last entry. A file that doesn't check out raises \`ValueError\`.
- **Other writers.** Before each append, the writer checks whether the file changed since its last write (its inode, size, times and last line). It reads it again only when it did. It takes on entries another writer added. If the file was cut short, rewritten or forked behind its back, it refuses with \`ValueError\` and writes nothing.
- **The file itself.** The path must name a regular file. A symbolic link at the path, or another file swapped in after the trail was opened, is refused with \`ValueError\`. On POSIX the file must also have exactly one hard link and belong to the user running the writer. That's checked at open and at every append.
- **Parent folders.** Only the last part of the path is checked. A symbolic link in a parent folder is followed, so keep the trail in a folder only its writer can change.
- **Exact lines.** Every line must be exactly the line the writer writes for its entry. A line with an extra key, a key given twice, or any other change of form is refused with \`ValueError\` (\`entry_malformed\`), even when the hash chain would still check out.
- **After a crash.** A crash in the middle of a write can leave a torn last line, and then the file no longer opens. \`truncate_torn_tail(path)\` cuts that line off and returns how many bytes it removed. It never runs by itself.
- **Cut from the end.** A shorter chain still checks out on its own, so the log alone can't show that entries were cut from its end. A signed head can. \`signed_head\` signs the entry count and the last entry's hash. Keep it somewhere the writer can't rewrite. \`verify_against_head\` then reports \`truncated\` or \`head_mismatch\`. To check on open, pass \`head=\` and \`head_public_key=\` to \`AuditTrail(path, ...)\`.
- **Safe writes.** New files are owner-only (mode 0600). Appends take a file lock, and each entry is flushed to disk.
- **Export.** \`signed_export\` covers the whole trail with one proof. \`verify_export\` returns \`(ok, reasons)\`, with reasons such as \`chain_broken_at_seq:2\`, \`head_mismatch\` or \`entry_malformed:1\`. The key can be a Multikey string, a JWK or a key object.
- **Human review.** A human-oversight attestation (\`build_human_oversight_attestation\`) records that its signer named a reviewer and a decision. On its own, it doesn't show that the named person reviewed the action.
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
- A heartbeat validator holds its sessions, any revocation, and any proof that its key was copied.

\`vouch history\` reads them all for one agent DID, checks every record, and lays them out in one timeline.

\`\`\`bash
vouch history did:key:z6Mk... \\
  --audit-trail audit.jsonl --audit-head audit-head.json --audit-head-key z6Mk... \\
  --flight-recorder ~/.vouch/logs/flight_recorder.log \\
  --transparency receipts.jsonl \\
  --grants ./grants \\
  --validator-dir ~/.vouch/validator \\
  --vouchers vouchers.json
\`\`\`

Every source is optional, and each can be given more than once. With no source named, it reads the flight recorder log and the validator's data folder from their usual places, when they exist. Add \`--json\` for JSON instead of a table.

## What counts as checked

A record is marked ok only when it checks out against something you vouch for.

Why? Anyone can make a did:key and sign with it, and anyone can write a fresh hash chain. So a DID or a chain on its own proves nothing about who wrote a record.

- **Signers you trust.** Pass the key of each grant issuer, validator or other signer you trust with \`--key DID=KEY\` (a Multikey or a JWK). A grant or voucher from a signer you didn't name is shown as unchecked.
- **The agent itself.** The agent's own did:key is checked from the DID itself, because only the agent holds that key.
- **Post-quantum signers.** For a signer that signs with a post-quantum proof set, also pass its ML-DSA-44 key with \`--key DID=mldsa44:MULTIKEY\` (the \`publicKeyMultibase\` of that key in its DID document). Without it, history can't know a post-quantum proof was expected. A proof set is then shown as unchecked, and one cut down to its Ed25519 proof looks like an ordinary signed record. With the key, the whole proof set is checked. A grant, log entry or session opening from that signer with no ML-DSA-44 proof fails with \`post_quantum_proof_missing\`.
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

An old voucher or grant is history, so its expiry isn't a failure. Only its signature is checked.

The command never goes to the network. It never copies call arguments, keys or proof values into the timeline. It exits with 1 when any record failed its check, so a script can stop on it, and with 2 on bad input.

## In code

\`\`\`python
from vouch.accountability.history import build_history, render_table

records = build_history(
    did,
    audit_trails=["audit.jsonl"],
    audit_heads=["audit-head.json"],
    audit_head_key="z6Mk...",
    validator_dirs=["/data/validator"],
    keys={"did:web:boss.example.com": "z6Mk..."},
)
print(render_table(did, records))
\`\`\`

\`history_json(did, records)\` gives the same timeline as one JSON object, with a count for each mark.

A source on its own can't prove it's complete, or who wrote it. That's what the signed head of an audit trail is for: keep it somewhere the trail's writer can't change.

Validator journals and revocation lists are the validator's own files, with no signature. Trust them as far as you trust the machine they came from.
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

ok, subject, reasons = verify_commitment_reasons(commitment, agent.get_public_key_multikey())
# ok is True and reasons is []
\`\`\`

Keep \`secret\` (the claim and salt). You need it to settle a private commitment later.

## Settle it once the result is known

\`\`\`python
from vouch.accountability.outcomes import attest_outcome, verify_attestation_reasons

settler = Signer.from_keypair(generate_did_key_identity())   # may be a third party

# the settler observes the result and binds it to the commitment
attestation = attest_outcome(
    settler,
    commitment=commitment,
    outcome={"result": "up", "evidence": "https://example.com/markets/42/settle"},
    secret=secret,
    matches=True,
)

ok, subject, reasons = verify_attestation_reasons(
    attestation,
    settler.get_public_key_multikey(),
    commitment=commitment,                                    # always pass it as a third party
    committer_public_key=agent.get_public_key_multikey(),
)
# ok is True and reasons is []
\`\`\`

A third-party verifier passes \`commitment=\` and \`committer_public_key=\`. With them, verification:

1. Compares the digest, the subject, the cited credential id, the issuer and the commit time against the commitment you hold.
2. Checks the commitment's own proof.
3. Refuses a settlement dated before its commitment.

Without them, it checks the settler's proof, and that the revealed claim matches the digest the attestation cites.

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

The Pacing Profile (\`vouch.profiles.pacing\`, Python) is a set of checks for that. Every record is a Vouch Protocol credential with an \`eddsa-jcs-2022\` proof, so it verifies the same way as any other credential.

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

The verifier names the log by its public key and its log identifier, and holds a current Signed Tree Head of its own (\`TrustedLog(public_key=..., log_id=..., head=...)\`). A Signed Tree Head is the log's signed summary of everything in it so far.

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
    return kp, Signer(private_key=kp.private_key_jwk, did=kp.did)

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
trusted = TrustedLog(public_key=log_kp.public_key_jwk, log_id=LOG_ID, head=head)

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

### Others
- \`chain_census(..., period=...)\` names the period the new census is for, so every decommission must name it.
- \`reconcile(..., mandate=..., mandate_public_key=...)\` checks the mandate that ties together the operator's ledger and the provider receipts.
- \`authorize_step(..., ledger=...)\` takes the same ledger \`accumulate\` used and debits it, so one receipt can't back two steps.
- \`concern_object(..., max_gap_seconds=...)\` sets how long the author's "still alive" chain may go quiet before the concern is released.
- The fuse increment is the operator's own figure, unless the verifier passes the one it expects. Author classes, custody classes and oversight work classes are the signer's own labels.

## Where to read more

See [the Pacing Profile design document](https://github.com/vouch-protocol/vouch/blob/main/docs/pacing-profile.md) and PAD-125 to PAD-135 in \`docs/disclosures/\`.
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

Make a new agent identity: a DID, an Ed25519 key, and an ML-DSA-44 key for post-quantum signing. By default it asks for a passphrase and saves the identity to your local keystore.

- **With no \`--domain\`**, the identity is a \`did:key\`. The DID carries its own public key, so it needs nothing hosted, and anyone can check what it signs, offline.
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

### vouch did-document

Print the DID Document to host for your did:web identity, at the address \`vouch init --domain\` names. It lists the Ed25519 key that signs.

- \`--out <FILE>\` write it to a file instead of printing it
- \`--did <DID>\` the saved identity, when you have more than one
- \`--post-quantum\` also list the post-quantum key. Verifiers then require a post-quantum proof on everything the DID signs, so use it once you sign with both proofs (for example with \`signing.hybrid\` set in the sidecar's policy file)

A did:key needs no DID Document, so for one this says there is nothing to host.

### vouch sign "<message>"

Sign a message or action and print a credential.

- With no key flags, it loads your saved identity. It asks for the passphrase if the identity is locked, or reads \`VOUCH_KEY_PASSPHRASE\`.
- \`VOUCH_KEY\` (with \`VOUCH_DID\`) names a different key to sign with.
- With several saved identities, name one with \`--did\` or \`VOUCH_DID\`.

To sign an action, pass \`--json\` with an \`action\`, a \`target\` and a \`resource\`. For example: \`vouch sign --json '{"action":"read","target":"calendar","resource":"calendar/alice"}'\`.

- \`<message>\` the message to sign (positional)
- \`--json\` parse the message as a JSON payload instead of wrapping it as a string
- \`--key <WHERE>\` where the key is, in the \`VOUCH_KEY\` forms: a key file path, \`keyring:<did>\` or \`ephemeral\`. A key typed on the command line is refused, because it would stay in your shell history; put it in \`VOUCH_KEY\` instead
- \`--did <DID>\` agent DID
- \`--header\` prefix the output with \`Vouch-Credential: \`
- \`--valid-for <DURATION>\` how long the credential stays valid, such as 30s, 10m or 2h (default 5m)
- \`--parent <FILE>\` sign under a grant, or a grant chain file (a JSON list, root first). See \`vouch delegate\`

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

- \`<token>\` the credential to verify: a file or JSON (positional)
- \`--key <JWK>\` public key as a Multikey or JWK JSON
- \`--trust <DID or domain>\` a trusted starting point for a delegation chain (repeatable)
- \`--policy <FILE>\` read \`trust.roots\` from this policy file. Without \`--trust\`, the roots come from \`--policy\`, \`VOUCH_POLICY\`, \`./vouch-policy.json\`, or else \`$VOUCH_DIR/policy.json\` (which \`vouch trust\` writes)
- \`--did-log <FILE>\` a did:webvh log file to read instead of fetching it (repeatable)
- \`--json\` output as JSON

### vouch delegate

Give another agent's DID part of what you may do. The grant is a signed credential. It names a delegate, an action (or a comma-separated list), a resource and, if you like, a target. It lasts one hour unless you pass \`--valid-for\`.

With \`--parent <FILE>\` (a grant you hold, or the grant chain you were handed), it passes on a narrower part. The output is the grant chain to hand the delegate. A grant that's broader than its parent is refused.

- \`--to <DID>\` the delegate's DID (\`vouch whoami\` on their machine prints it)
- \`--action <A>\`, \`--target <T>\`, \`--resource <R>\` what the grant covers. The resource is a plain prefix, not a pattern: \`--resource reports\` covers \`reports\` and anything under it, such as \`reports/q3\`, but not \`reportsX\`
- \`--parent <FILE>\` pass on part of a grant you hold
- \`--valid-for <DURATION>\` how long the grant stays valid, such as 30m or 8h (default 1h)
- \`--out <FILE>\` write to a file instead of printing
- \`--did <DID>\` your DID, when you have more than one saved identity

### vouch trust and vouch untrust

- \`vouch trust <DID>\` saves a starting point for delegation chains. A bare domain such as \`example.org\` means \`did:web:example.org\`.
- \`vouch trust\` alone lists them.
- \`vouch untrust <DID>\` removes one.

They're saved as \`trust.roots\` in \`$VOUCH_DIR/policy.json\` (\`~/.vouch/policy.json\` by default), which only the command-line tools read. A service names its roots in its own policy file, and library verifiers read only what they're given.

### vouch policy

The policy file, \`vouch-policy.json\`, is the one file that every guard, the MCP signer, the validator, the sidecar and the media server read. See "One policy file for every guard".

- \`vouch policy init [FILE]\` writes a starter file (\`vouch-policy.json\` by default). \`--target <T>\` names the service, and \`--force\` replaces a file that is there
- \`vouch policy check [FILE]\` loads the file, lists every problem with its place in the file, and prints the policy as it will be applied

### vouch keys convert

Turn an older key into the current key file format, once. The old key is left where it was, so delete it once the new file works.

\`\`\`bash
vouch keys convert old-key.jwk --did did:web:agent.example.com --out agent-key.json
vouch keys convert --from-keystore did:web:agent.example.com --to-keyring
\`\`\`

- \`FILE\` an older key file: a private Ed25519 JWK or an identity file
- \`--from-keystore <DID>\` the identity \`vouch init\` saved for this DID
- \`--from-keyring <DID>\` an identity an older release kept in the operating system's keyring
- \`--did <DID>\` the DID the key belongs to (needed for a bare JWK)
- \`--out <PATH>\` write the key file here (never overwrites), or \`--to-keyring\` to save it in the operating system's keyring under its DID

### vouch sidecar

Run the signing sidecar. It's a small local server that holds your agent's key and signs what the agent is about to do, so the model never has the key.

The sidecar is the Go \`vouch-sidecar\` binary. \`vouch sidecar\` finds the binary and starts it with your flags. When it finds none, it downloads the binary for your platform from the sidecar's GitHub release, and checks it against the release's \`SHA256SUMS\` before running it. You can also use the container image, or point \`VOUCH_SIDECAR_BIN\` at one you have.

It needs a policy file. With no flags, it signs as the identity \`vouch init\` saved, asking for the passphrase if it has one.

- \`--policy <FILE>\` the policy file (or \`VOUCH_POLICY\`, or \`./vouch-policy.json\`). Its \`rules\` say what the sidecar signs, and its \`signing\` section sets the validity window (\`defaultValidity\`, \`maxValidity\`), the post-quantum proof set (\`hybrid\`) and consent (\`consent\`)
- \`--did <DID>\` which identity to sign as, when the keystore holds more than one
- \`--key <FILE>\` where the key is, in place of the keystore: a key file, \`keyring:<did>\`, \`kms:aws:<key>\`, \`kms:gcp:<key version>\` (an Ed25519 key in AWS KMS or Google Cloud KMS, which cannot be combined with \`signing.hybrid\`), or \`ephemeral\` for a throwaway key for local testing (the same forms as \`VOUCH_KEY\`)
- \`--host <ADDRESS>\` and \`--port <PORT>\` where to listen (default 127.0.0.1:8877). Listening beyond this machine needs \`VOUCH_SIDECAR_TOKEN\`
- \`--otel-endpoint <URL>\` send traces to an OpenTelemetry collector
- \`-s\` or \`--sensitive\` stops the start in this release
- \`--verbose\` log every request

### vouch validator

Run one heartbeat validator as a small web service (needs \`pip install "vouch-protocol[validator]"\`). Agents send a signed heartbeat at every interval, and get back a short-lived SessionVoucher signed by the validator's own key.

The policy file's \`heartbeat.validator\` section sets which agents it accepts, how often they send heartbeats, how long vouchers last, and whether heartbeats must name this validator.

- \`--policy <FILE>\` the policy file (or \`VOUCH_POLICY\`, or \`./vouch-policy.json\`)
- \`--did <DID>\` picks the validator's own identity from the keystore, and \`--key <FILE>\` uses a key file instead. A locked identity opens only with \`VOUCH_KEY_PASSPHRASE\`, because the validator never prompts
- \`--create-identity\` make and keep a did:key identity, only when the keystore holds no identity file at all (saved locked when \`VOUCH_KEY_PASSPHRASE\` is set)
- \`--dev\` use a throwaway key. Needs \`--did\`, as in \`--dev --did <DID>\`
- \`--host <ADDRESS>\` (default 127.0.0.1, also \`VOUCH_VALIDATOR_HOST\`) and \`--port <PORT>\` (default 8088, also \`VOUCH_VALIDATOR_PORT\`). The validator speaks plain HTTP, so put a TLS proxy in front of it for network use
- \`--data-dir <DIR>\` where revocations made with \`POST /revoke\` are saved (default \`~/.vouch/validator\`, or set \`VOUCH_VALIDATOR_DATA_DIR\`). A restart keeps them, and replicas don't share them. Each validator needs its own folder. At start it refuses a folder another running validator holds, one other users can change, or one it can't write to. Keep it on a local disk, since the folder lock doesn't hold on a network share. The owner and permission checks run on POSIX systems (Linux, macOS) only
- \`--trusted-authority <DID=KEY>\` an authority whose AuthorityState the validator takes (repeat for each), and \`--max-authority-state-seconds\` the longest lifetime of such a state
- \`--session-lineage <off|report|enforce>\` and \`--lapse-requires-reset\` (see Session lineage in the Heartbeat Quickstart)

\`POST /revoke\` works only when \`VOUCH_VALIDATOR_REVOKE_TOKEN\` is set.

### vouch history <did>

Show one agent's history from the records this machine keeps, each one checked (see One agent's history).

\`\`\`bash
vouch history did:key:z6Mk... --audit-trail audit.jsonl --audit-head audit-head.json --audit-head-key z6Mk...
\`\`\`

- \`--audit-trail <FILE>\` an audit trail (JSONL), and \`--audit-head <FILE>\` its signed head; the n-th head goes with the n-th trail
- \`--audit-head-key <KEY>\` the key the heads are checked with, or \`--audit-head-signer <DID>\` a DID you trust to sign heads, its key given with \`--key\`
- \`--flight-recorder <FILE>\`, \`--transparency <FILE>\` (receipts with \`entry\`, \`index\`, \`proof\` and \`sth\`), \`--grants <PATH>\`, \`--validator-dir <DIR>\` and \`--vouchers <PATH>\` the other sources
- \`--key <DID=KEY>\` the public key (a Multikey or JWK) of a signer you trust. \`--key DID=mldsa44:MULTIKEY\` gives a signer's ML-DSA-44 key, so its post-quantum proofs are checked and its records without one fail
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

Run the MCP signer server (needs \`pip install "vouch-protocol[mcp-signer]"\`, or \`pip install vouch-mcp-signer\`, which also installs the \`vouch-mcp-signer\` command). It signs only what the policy file's rules allow for its own DID.

- \`--policy <PATH>\` the policy file (or \`VOUCH_POLICY\`, or \`./vouch-policy.json\`)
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

### vouch media verify <image>

Check an image's signature. \`--json\` for JSON, \`--c2pa\` to check a C2PA manifest instead.

- A native signature is checked against the key of the DID it names.
- A C2PA manifest counts as valid only when its own validation state is Valid or Trusted, with no failures.

Native records signed in the older formats 3.1 and 3.0 still verify, with a warning. Their fingerprint covers the pixels (and, in 3.1, a listed set of display settings), not the whole file. So an old sidecar also verifies a copy whose other display settings were edited. In Python, \`verify_image_native(path, min_version="3.2")\` accepts only records that cover the whole file, and fails older ones with a reason.

## Scan

### vouch scan [path]

Look through a file or folder for Vouch Protocol private keys left lying around (the open-source detection stage of PAD-058). A missing path exits with status 2.

- \`[path]\` file or directory (default: current directory)
- \`--json\` findings as JSON
- \`--exit-nonzero-on <critical|high|medium|low>\` exit non-zero at or above this severity (default: critical)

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
- \`--kernel-optional\`, \`--allow-privileged-agent\`, \`--grant-offline\` run with a grant even where the kernel cannot enforce all of it, as root, or without a revocation check; the report says so

## Attribution

\`vouch attribute\` records which parts of your code a human wrote and which an AI wrote, and produces a signed manifest (PAD-061). Its subcommands are \`record\`, \`hook\`, \`finalize\`, \`blame\` and \`verify\`. Most accept \`--session <id>\`.

- \`vouch attribute record <path>\` record a single AI edit
- \`vouch attribute hook\` read a Claude Code PostToolUse event from stdin and record the edit
- \`vouch attribute finalize\` sign the manifest for the session
- \`vouch attribute blame <path>\` show per-line authorship (AI / human / prior)
- \`vouch attribute verify\` verify a manifest's signatures and region completeness. \`--ai-key did:key:...\` pins the AI session key you expect

## Helper binaries

These are separate programs you run directly (not as vouch subcommands):

- \`vouch-mcp-signer\` Model Context Protocol server, exposes Vouch Protocol signing and verification to MCP-aware agents (the same as \`vouch mcp-signer\`)
- \`vouch-sidecar\` the Go Identity Sidecar, the one sidecar. Download it from a \`sidecar-v*\` release on GitHub, run the container image, or build it from source with \`go-sidecar/build-native.sh\`. The browser extension and the SDK clients talk to it on port 8877
`,
      },
      {
        id: 'assistants',
        title: 'AI assistants',
        summary:
          'Get help with Vouch Protocol from Claude, ChatGPT, Gemini or the chat on this site.',
        body: `
This guide helps you set up an AI assistant that already knows Vouch Protocol. Use it when you'd rather ask questions or get code written than read the docs.

Four assistants already know Vouch Protocol. They share one knowledge base, so they give the same answers. Pick the one that lives where you already work:

- **Claude skill**: for Claude Code. It reads your repo, edits files and runs commands, so it suits hands-on integration work.
- **OpenAI custom GPT**: a configuration you paste into ChatGPT's GPT builder.
- **Gemini Gem**: a configuration for Google Gemini, handy next to Docs, Sheets and Gmail.
- **The Vouch Assistant**: the chat helper on this website. It signs real credentials as it works, and you can run your own copy.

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
cp -r vouch/claude-skill/skills/vouch-protocol ~/.claude/skills/vouch-protocol
\`\`\`

\`\`\`powershell
git clone https://github.com/vouch-protocol/vouch
Copy-Item -Recurse vouch\\claude-skill\\skills\\vouch-protocol "$env:USERPROFILE\\.claude\\skills\\vouch-protocol"
\`\`\`

Restart Claude Code and run \`/skills\`. You should see \`vouch-protocol\` listed.

### What triggers it

The skill loads when your prompt mentions \`vouch-protocol\`, \`did:web\`, \`eddsa-jcs-2022\`, \`mldsa44-jcs-2024\`, \`BitstringStatusList\`, \`SessionVoucher\`, \`Heartbeat Protocol\`, or natural-language variants like "sign a credential with Vouch" or "verify a Vouch credential."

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
6. Optionally add Actions: paste \`actions.yaml\`, configure auth per \`actions-auth.md\`. This lets the GPT call the hosted Vouch Assistant to sign for you.
7. Save as "Only me" first. Test in the preview pane. Promote to "Anyone with the link" or "Public" when you are satisfied.

### Why we publish the config instead of a shared GPT

A custom GPT belongs to one OpenAI account, and it can't be forked. With the source in the repo, your team builds a copy it owns, can check, and can update.

### Updating

When Vouch Protocol changes an SDK or ships a new cryptosuite, pull the latest \`openai-gpt/\` from the repo. In the GPT editor, replace the knowledge files (the builder matches them by filename), and bump the version note in the Instructions.

## Creating the Gemini Gem {#gemini-gem-create}

### Build steps

You need Gemini Advanced or Google AI Pro for all ten knowledge files. The free tier takes fewer files.

1. Open https://gemini.google.com/gems/create.
2. Click New Gem.
3. Paste \`gemini-gem/name.txt\`, \`description.txt\`, and \`instructions.md\`.
4. Upload all files in \`gemini-gem/knowledge/\`.
5. Add the prompts from \`examples.md\` as the Gem's Examples.
6. Click Preview and run a test prompt.
7. Save & share (Private / Anyone with the link / Workspace org).

### Workspace integration

Gems live inside Gemini, so they can use Google Workspace tools. The Vouch Protocol Gem is told to:

- Confirm before creating any Doc, Sheet, or email.
- Use Google Search when you ask about current GitHub state.

### Free tier vs Advanced

On the free tier, upload four files: \`overview.md\`, \`quickstart.md\`, \`credential-format.md\` and \`troubleshooting.md\`. Gemini Advanced and Workspace plans take all ten files and longer conversations.

### Sharing inside your Workspace org

In the Gem's Save dialog, choose "Visible to anyone in [your org]". Workspace admins can install Gems for all users from the admin console.

## Gemini CLI and Antigravity CLI {#gemini-cli}

The \`gemini-extension/\` folder installs in both Google terminal agents. It connects them to \`vouch-mcp-signer\`, the Vouch Protocol MCP server. The signing key stays in the server's process, so the model only ever sees signed credentials.

\`\`\`bash
pip install vouch-mcp-signer   # the MCP server
vouch init -y                  # an identity in ~/.vouch
vouch policy init              # ./vouch-policy.json: what this agent may sign
gemini extensions install https://github.com/vouch-protocol/vouch --path gemini-extension
\`\`\`

For the Antigravity CLI, install the same folder as a plugin: \`agy plugin install <path to gemini-extension>\`, then \`agy plugin enable vouch\`.

It brings an always-on rule and three skills: \`vouch-sign\`, \`vouch-identity\` and \`vouch-session\`. At install, both ask for \`VOUCH_KEY\` and \`VOUCH_KEY_PASSPHRASE\` (kept in the keychain), \`VOUCH_DID\`, \`VOUCH_POLICY\` and \`VOUCH_DIR\`.

## Running the Vouch Assistant yourself {#assistant-local}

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

### The hosted assistant's DID, A2A endpoint and agent card

The hosted Vouch Protocol Assistant uses the DID \`did:web:agent.vouch-protocol.com\`. It resolves to \`https://agent.vouch-protocol.com/.well-known/did.json\`, which the assistant serves itself from its sidecar's key. Check a credential it signed with \`vouch.verify(credential)\`.

Other agents can reach it over A2A (agent-to-agent messages):

- \`POST /a2a\` takes a JSON-RPC 2.0 \`message/send\` request with text parts. It answers the same way the chat does, with the same 4000-character limit. The reply's signed Vouch Protocol credential is in \`metadata.vouchCredential\`. It only answers questions here: no actions can be run through it.
- \`GET /.well-known/agent-card.json\` returns the signed A2A agent card. It's signed with \`vouch.integrations.a2a.sign_agent_card\` when the sidecar starts, is valid for 90 days, and lists \`https://agent.vouch-protocol.com/a2a\` as its URL.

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

- **L1 Credential**: the basics. Turning JSON into the same bytes every time (RFC 8785 JCS), \`eddsa-jcs-2022\` sign and verify, the validity window (an expired or not-yet-valid credential is refused), and replay protection (one credential shown twice to a verifier is accepted once).
- **L2 Structural-Security**: everything in L1, plus BitstringStatusList revocation, grants that only ever narrow when passed on, the Identity Sidecar's allow and deny behaviour, and a hash-linked audit trail.
- **L3 State Verifiable plus Post-Quantum**: everything in L2, plus the post-quantum proof set (an \`eddsa-jcs-2022\` proof and an \`mldsa44-jcs-2024\` proof over the same document), the Heartbeat renewal chain, and an M-of-N validator quorum.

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

## How the extra signals are checked

\`vouch grade <domain>\` and the web grader also report three extra signals: post-quantum, revocation and agent card. Each is reported only when the evidence checks out, with a reason beside it (in the CLI text, and under \`signals.reasons\` with \`--json\`).

- **Post-quantum**: a well-formed ML-DSA-44 public key (1312 bytes) controlled by the DID and listed in \`assertionMethod\`.
- **Revocation**: a \`BitstringStatusList\` service whose https endpoint returns a \`BitstringStatusListCredential\` issued by the same DID, inside its validity period, with a decodable \`encodedList\` and an \`eddsa-jcs-2022\` proof that verifies against an \`assertionMethod\` key.
- **Agent card**: \`verified\` when the card's \`vouchCredential\` is issued by the domain's DID, bound to the card URL, and verifies; \`declared\` when the card only names a DID; \`no\` otherwise.

These signals don't change the score: it stays 60 for the DID and 40 for the key. Fix lines say what was found.

Every fetch is https only, to public addresses, with redirects checked again and limits on size and time.

The full method is published at [/agent-trust-index/methodology](/agent-trust-index/methodology/). The data is real and the scan is reproducible.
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

- It's signed with the \`eddsa-jcs-2022\` cryptosuite, the same default format every Vouch Protocol SDK produces.
- It's issued by \`did:web:vouch-protocol.com:contributors\`, which links back to the project's root identity \`did:web:vouch-protocol.com\`.
- It names the author of the merged commits. So credit stays with the right person, even when a maintainer passes on a contribution for someone else.

## Verify it

It's a normal Vouch Protocol credential, so anyone can check it with the SDK or the hosted verifier:

\`\`\`python
import vouch

# The issuer's key comes from the contributor DID document.
is_valid, passport = vouch.verify(credential)
print(is_valid, passport.sub if is_valid else None)
\`\`\`

Badges issued after the project root's grants are re-minted carry a chain back to the root. They verify with \`vouch.verify(credential, trusted_roots=["vouch-protocol.com"])\`. Until then, badges are issued without the chain, and verify against the contributor issuer's DID, as above.

Vouch Protocol remembers every short-lived credential it accepts until it expires, so it can't be used twice. Long-lived ones, such as badges, are meant to be shown many times. The contributor credential is long-lived, so it verifies every time it's shown.

## Getting started

New to the project? Pick up a [good first issue](https://github.com/vouch-protocol/vouch/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22). The badge is offered, never required.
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
- **Limits, stops and live trust**: physical limits checked before every move, an emergency stop you can verify, and trust that fades when a robot goes quiet.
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
ok, subject = identity.verify_robot_identity(cred, robot_key)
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
- \`mint_identity\` and \`verify_identity\`
- \`check_conformance\`, with \`build_conformance_attestation\` and \`verify_conformance_attestation\`
- \`verify_passport\`, \`check_action\` and \`sign_pq\`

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
ok, subject = identity.verify_robot_identity(cred, robot_key)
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
ok, subject = provenance.verify_provenance_attestation(att, robot_key, config=config)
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
ok, summary = passport.verify_passport(uri, robot_key)
\`\`\`

The passport carries a status: active, suspended or decommissioned. A suspended or decommissioned passport still verifies, and the status comes back with it, so the scanner can refuse to work with that robot. An expired or edited passport fails.

## Owners, key changes and retirement {#robotics-lifecycle}

Three signed records cover a robot's life after the factory:

- \`build_ownership_transfer\`: the current owner hands the robot to a new owner. Transfers link up into a chain that \`verify_custody_chain\` walks.
- \`build_custody_head\`: the robot signs which transfer it now follows and who owns it. \`verify_custody_chain\` names a current owner only when this head confirms the end of the chain.
- \`build_key_rotation\`: the robot's current key names its successor. The rotations form a key history (\`verify_key_history\`).
- \`build_decommission\`: the robot is retired, and a verifier should stop trusting it.

\`\`\`python
from vouch.keys import generate_identity
from vouch.signer import Signer
from vouch.profiles.robotics import (build_ownership_transfer, build_custody_head,
                                     build_key_rotation, build_decommission,
                                     verify_custody_chain)

seller = Signer.from_keypair(generate_identity(domain="seller.example.com"))
transfer = build_ownership_transfer(seller, robot_did=robot_did, to_owner="did:web:buyer.example.com")

new_key = Signer.from_keypair(generate_identity(domain="robot.example.com")).get_public_key_multikey()
rotation = build_key_rotation(robot, robot_did=robot_did, new_key_multibase=new_key)
retired = build_decommission(seller, robot_did=robot_did, reason="end of service life",
                             final_disposition="recycled")

# The robot confirms the end of the chain, with the verifier's challenge.
head = build_custody_head(robot, robot_did=robot_did, owner="did:web:buyer.example.com",
                          head_transfer_id=transfer["id"], challenge="check-381")

# The verifier names where the chain starts: the owner the robot began with.
keys = {seller.did: seller.get_public_key_multikey(), **robot_key}
ok, owner = verify_custody_chain([transfer], keys, robot_did=robot_did, origin_owner=seller.did,
                                 custody_head=head, challenge="check-381")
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
ok, current_body = verify_continuity_chain([a, b], agent_key)   # True, "body-b"
no_fork, _ = check_no_fork([a, b])                              # True
\`\`\`

Each earlier record has to still be valid when the next one starts, and no two may overlap. A record with no end date stays open, so a later record on another body counts as a fork.

It mirrors the ownership chain. There, one body passes between owners. Here, one mind passes between bodies.

## Signatures that last as long as the robot {#robotics-pq}

A robot fielded today may run for ten or twenty years. That is longer than today's Ed25519 signatures are expected to stay safe once large quantum computers exist.

\`sign_pq\` adds the post-quantum proof set to a robot credential: an \`eddsa-jcs-2022\` proof and an \`mldsa44-jcs-2024\` proof over the same document, each checkable on its own. ML-DSA-44 is the post-quantum signature from NIST FIPS 204.

- \`verify_robot_credential\` checks a robot credential whether it carries one classical proof or the proof set. So a fleet can move over one robot at a time.
- \`migrate_to_pq\` signs an existing classical credential again with the post-quantum key.

\`\`\`python
from vouch.profiles.robotics import sign_pq, verify_robot_credential, mint_robot_identity, SoftwareRootOfTrust

pq_identity = sign_pq(mint_robot_identity(robot, SoftwareRootOfTrust(kind="TPM"),
                                          make="Acme", model="AR-7", serial="SN-1"), robot)
ok = verify_robot_credential(pq_identity, robot_key,
                             mldsa44_public_key=robot.public_key_mldsa44_multikey())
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
\`\`\`

## Physical limits {#robotics-capability}

A \`PhysicalCapabilityScope\` credential carries the robot's limits: the most force it may apply (in newtons), its top speed, a slower top speed near people, the zones it may enter, and the shift windows it may work in.

Before each move, the controller asks \`check_physical_action\` whether the move fits. It gets back yes or no, and a reason for every limit the move breaks.

\`\`\`python
from vouch.profiles.robotics import (build_physical_scope_credential, verify_physical_scope_credential,
                                     check_physical_action, PhysicalAction)

cred = build_physical_scope_credential(authority, subject_did=robot_did,
    max_force_n=80.0, max_speed_mps=2.0, max_speed_near_humans_mps=0.5, allowed_zones=["cell-3"])
ok, scope = verify_physical_scope_credential(cred, authority_key)

res = check_physical_action(scope, PhysicalAction(speed_mps=1.5, near_humans=True))
# res.ok is False: 1.5 m/s is over the 0.5 m/s cap near people
\`\`\`

A limit that isn't set isn't checked, by design.

When authority is handed down, \`attenuates(parent, child)\` makes sure it only shrinks. A child that raises a cap, drops a cap, adds a zone or widens a time window is refused.

## Trust that fades when a robot goes quiet {#robotics-liveness}

An identity or limits credential stays valid until someone revokes it. A robot that drifts, gets tampered with or goes dark should lose trust on its own. The robot heartbeat does that.

Every interval, the robot signs a \`RobotHeartbeatCredential\` with a short summary of what it physically did. A \`MotionCollector\` records each commanded move and checks it against the signed limits. Its summary holds:

- the peak force
- the peak speed
- the peak speed near people
- any zone breaches
- one flag, \`withinEnvelope\`: did it stay inside its limits?

\`\`\`python
from vouch.profiles.robotics import liveness

col = liveness.MotionCollector(scope=scope)
col.record(force_n=12.0, speed_mps=0.4, near_humans=True, zone="cell-3")
hb = liveness.build_robot_heartbeat(robot, session_id="sess-1",
    interval_index=0, motion_digest=col.digest(), interval_seconds=30)
ok, subject = liveness.verify_robot_heartbeat(hb, robot_key)
live = liveness.is_live(hb)                            # fresh AND within the limits
\`\`\`

\`is_live\` is true only while heartbeats keep arriving on time and the last one stayed within the limits. A stale heartbeat, a breach, or a heartbeat dated too far in the future all turn it false.

## Narrower limits as parts wear {#robotics-wear}

Motors wear, joints loosen and sensors drift. A robot can sign its own wear level over time and work inside tighter limits as it ages.

1. \`build_wear_attestation\` signs a wear level from 0 (as new) to 1 (fully worn), with optional measurements.
2. Each record links to the one before. So \`verify_wear_chain\` reads a history nobody can quietly edit or cut short. The first record must start it, and the newest must be fresh (a day by default, \`max_age_seconds\`).
3. Ask the robot for a reading with your own \`challenge\` before you rely on it.
4. \`attenuate_for_wear\` scales the force and speed caps down by the wear level. The result is a valid narrowing of the original limits.

\`\`\`python
from vouch.profiles.robotics import build_wear_attestation, verify_wear_chain, attenuate_for_wear

w1 = build_wear_attestation(robot, robot_did=robot_did, wear_level=0.1)
w2 = build_wear_attestation(robot, robot_did=robot_did, wear_level=0.3,
                            prev_proof=w1["proof"]["proofValue"], challenge="check-512")
ok, latest = verify_wear_chain([w1, w2], robot_key, challenge="check-512")
narrowed = attenuate_for_wear(scope, latest["wearLevel"])   # caps scaled to 0.7
\`\`\`

## The kill switch

An emergency stop should say who pressed it, what it covers and why. A \`KillSwitchCredential\` does that. Give the verifier a list of authorities allowed to stop the robot, and a stop from anyone else is refused.

\`\`\`python
from vouch.profiles.robotics import blackbox

stop = blackbox.build_killswitch_credential(authority, target=robot_did,
    reason="human in path", scope=["arm", "drive"])
ok, subject = blackbox.verify_killswitch_credential(stop, authority_key,
    trusted_authorities={authority.did})
\`\`\`

The kill switch stops one robot on the spot. To take away a credential for every verifier, use revocation, covered in the fleets guide.

## Two-person rule {#robotics-quorum}

Some actions are serious enough that no single person should order them alone: large force near a person, or a move that cannot be undone. A physical quorum asks for several approvals first.

Think of a bank vault that needs two keyholders. Each approver signs a \`PhysicalActionApprovalCredential\` for the same action and robot. \`verify_action_authorization\` counts the different approvers from the approved set, and says yes only when enough of them agreed.

\`\`\`python
from vouch.keys import generate_identity
from vouch.signer import Signer
from vouch.profiles.robotics import build_action_approval, verify_action_authorization

approvers = [Signer.from_keypair(generate_identity(domain=f"approver{i}.example.com")) for i in range(3)]
approver_keys = {a.did: a.get_public_key_multikey() for a in approvers}
approvals = [build_action_approval(a, action_id="weld-7", robot_did=robot_did) for a in approvers[:2]]
authorized, who = verify_action_authorization(approvals, action_id="weld-7", robot_did=robot_did,
    approver_keys=approver_keys, threshold=2)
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
ok, _ = verify_provenance_attestation(att, robot_key, config=config)
assert ok

# 2. Gate the move. 3. Record the decision.
box = BlackBoxLog(os.urandom(32))
proposed = PhysicalAction(speed_mps=1.5, near_humans=True)
result = check_physical_action(scope, proposed)
box.append("actuation_allowed" if result.ok else "actuation_denied", {"reasons": result.reasons})
chain_ok, error = verify_blackbox_chain(box.entries())
\`\`\`

The gate needs nothing from the model. A denied move never reaches the motors.

The full loop runs in \`examples/robotics_vla_accountability_loop.py\`, with TypeScript, Go and Rust versions. The \`check_action\` gate is in every wrapper SDK. On ROS 2, the \`vouch_ros2\` package runs this loop as a node, with signed requests on top (see The ROS 2 action gate).
`,
      },
      {
        id: 'robotics-ros2',
        title: 'The ROS 2 action gate',
        summary:
          'A ROS 2 node that lets only signed, safe actions reach the motors, and records every decision.',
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

The gate needs \`vouch-protocol\` in the Python that ROS uses. That comes from PyPI. The package itself is copied from the repository into a colcon workspace:

\`\`\`bash
source /opt/ros/jazzy/setup.bash
python3 -m pip install --break-system-packages vouch-protocol   # Ubuntu 24.04
mkdir -p ~/robot_ws/src && cp -r integrations/ros2 ~/robot_ws/src/vouch_ros2
cd ~/robot_ws && rosdep install --from-paths src --ignore-src -y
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
    action={"action_id": "a-17", "task": "pick up the cup", "force_n": 20.0,
            "speed_mps": 0.3, "near_humans": True, "zone": "cell-3"},
    valid_seconds=30,
)
publisher.publish(String(data=json.dumps(request)))
\`\`\`

List the planners the robot trusts in \`request.trusted_planners_json\`: a JSON object from each planner DID to its public key (a did:key can have an empty value). The gate refuses to start while it requires signatures (\`request.require_signature\`, on by default) and trusts nobody.

A field is optional only when no limit applies to it. Under a speed cap, an action with no \`speed_mps\` is refused with \`field_missing: speed_mps\`. An action that says nothing about its speed isn't slow. It's unchecked.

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
                              action={"task": "pick up the cup", "speed_mps": 0.3,
                                      "near_humans": True, "zone": "cell-3"},
                              parent=grant)
\`\`\`

On the robot, list the operator in \`request.trusted_operators_json\`. The gate checks the grant chain from the operator down, with the same Vouch Protocol code every SDK uses. Then it adds three rules:

- **A grant can only narrow the robot.** Its \`physicalScope\` and \`allowedTasks\` may only tighten the robot's own scope and each grant above it. The action must fit all of them.
- **Grants are short.** A grant valid for longer than \`request.max_grant_valid_seconds\` (one day by default) is refused.
- **Revoked grants are refused when the robot can see the list.** A grant with a \`credentialStatus\` is checked against its status list: synced copies in \`request.status_list_dir\` first, then HTTPS when \`request.fetch_status_lists\` is on. A robot that can't reach the list carries on, and the grant's short life limits how long a revoked planner can keep driving. The black box records which it was.

Each grant failure has one fixed reason on the denial topic: \`grant_operator_not_trusted\`, \`grant_chain_malformed\`, \`grant_lifetime_too_long\`, \`grant_expired\`, \`grant_not_for_this_robot\`, \`grant_chain_invalid\`, \`grant_scope_malformed\`, \`grant_widens_scope\`, \`grant_revoked\`, \`grant_status_invalid\` or \`outside_grant\`.

## What the actuators get {#robotics-ros2-payload}

An allowed action goes out on the actuator topic. At the top level it holds only what the gate checked or set:

- \`action_id\`, \`task\`, \`force_n\`, \`speed_mps\`, \`near_humans\`, \`zone\` and \`time_hm\`, each once, in \`snake_case\`
- the \`vouch*\` keys the gate adds

Every other key the planner sent goes, unchanged, under one \`extra\` object. A planner's own key that starts with \`vouch\` is dropped.

\`\`\`json
{
  "task": "pick up the cup",
  "speed_mps": 0.3,
  "near_humans": true,
  "zone": "cell-3",
  "time_hm": "09:30",
  "extra": { "gripper": "soft" },
  "vouchEntryHash": "u3Qy...",
  "vouchPlanner": "did:key:z6Mk...",
  "vouchRequestId": "urn:uuid:..."
}
\`\`\`

**Actuators must read limits only from the top-level fields.** Nothing under \`extra\` was checked. A planner can put \`SPEED_MPS\` or \`limits.speed_mps\` there, and the gate doesn't read any of it.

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
# Recount the summary from the ledger...
ok, subject = safety_record.verify_safety_record(rec, inspector_key, entries=log.entries())
# ...or accept the summary alone from an issuer you trust.
ok, subject = safety_record.verify_safety_record(rec, inspector_key, trusted_issuers={inspector.did})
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
ok, subject = perception.verify_perception_attestation(att, robot_key, frame=frame_bytes)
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
ok, subject = verify_fused_attestation(att, robot_key, fused_output=world_model)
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
ok, subject = verify_consent_evidence(ev, robot_key, capture=frame, consent_tokens=[token],
                                      bystander_keys={person.did: person.get_public_key_multikey()})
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
ok, subject = verify_safety_evidence(ev, robot_key, entries=rec.entries())
\`\`\`

Given the entries, the check confirms the chain is whole, its length matches the sealed count, and its last hash matches the sealed one. A record that was edited, cut short, added to or reordered is refused. The entries stay encrypted the whole time.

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
    ok, subject = verify_conformance_attestation(att, assessor_key)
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

The examples use \`robot\`, \`robot_did\` and \`robot_key\` from the getting-started guide.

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

policy = handshake.TrustPolicy(trusted_domains={"robot-a.example.com"})
hello = handshake.build_hello(a, proposed_scope=["lift", "carry", "scan"], peer_did=b.did)
accept = handshake.build_accept(b, hello=hello, hello_public_key=a_keys,
    policy=policy, offered_scope=["carry", "scan", "weld"])
ok, session = handshake.verify_accept(accept, b_keys, hello=hello, expected_nonce=hello["nonce"])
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
2. The robot signs an \`InfrastructureAccessRequest\` for one operation with \`build_access_request\`.
3. The door (or elevator, or charger) runs \`authorize_access\` on the spot, offline. It opens only when both signatures check out, the grant is current, both name the same robot and resource, and the operation is allowed.

\`\`\`python
from vouch.keys import generate_identity
from vouch.signer import Signer
from vouch.profiles.robotics import build_access_grant, build_access_request, authorize_access

operator = Signer.from_keypair(generate_identity(domain="building.example.com"))
grant = build_access_grant(operator, robot_did=robot_did, resource="door-3",
                           operations=["open", "close"], zone="cell-3", valid_seconds=3600)
request = build_access_request(robot, robot_did=robot_did, resource="door-3", operation="open")
seen_nonces = set()   # the door's memory of used requests: each works once
result = authorize_access(grant, request, {operator.did: operator.get_public_key_multikey()},
                          robot_key, seen_nonces=seen_nonces)   # result.ok is True
\`\`\`

The signed grant and request together are a record of who opened what. \`attenuates_grant\` checks that a grant handed down only narrows what it came from.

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
ok, current_holder = verify_handoff_chain([h1, h2], keys, task_id="tote-42", origin_actor=picker.did)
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

cred = revocation.attach_credential_status(scope_cred, robot,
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
ok, subject = verify_delegation_lease(lease, authority_keys, expected_robot=robot_did)
allowed = lease_permits(subject, PhysicalAction(force_n=10.0, zone="cell-3"), lease,
    public_key=authority_keys)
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
