import Link from 'next/link';
import CodeBlock from '@/components/CodeBlock';
import LangCodeBlock from '@/components/LangCodeBlock';
import PathChooser from '@/components/PathChooser';
import SignFirstAction from '@/components/SignFirstAction';

const FEATURES: Array<{ num: string; title: string; body: string; spec: string; href?: string }> = [
  {
    num: 'i.',
    title: 'Cryptographic Agent Identity',
    body: 'Every agent holds a Decentralized Identifier (did:web or did:key) backed by an Ed25519 keypair. No API keys, no shared secrets, no bearer tokens.',
    spec: '§6 Identity Model',
  },
  {
    num: 'ii.',
    title: 'Intent-bound Credentials',
    body: 'Every action is signed as a Verifiable Credential with Data Integrity proofs. The credential binds identity, action, target, and resource so nothing replays elsewhere.',
    spec: '§5 Credential Format',
  },
  {
    num: 'iii.',
    title: 'Resource-scoped Delegation',
    body: 'Multi-agent systems gain verifiable principal-to-sub-agent chains. Each link narrows the resource scope. No more "the agent did it" black boxes.',
    spec: '§9 Delegation Chains',
  },
  {
    num: 'iv.',
    title: 'Identity Sidecar Pattern',
    body: 'Private keys never enter the LLM context window. A separate Go binary (vouch-sidecar) signs on behalf of the agent over a local IPC channel.',
    spec: '§10 Identity Sidecar',
  },
  {
    num: 'v.',
    title: 'Continuous Trust via Heartbeat',
    body: 'Long-running agents renew SessionVoucher credentials on a periodic schedule. The trust model inverts from "trusted until revoked" to "untrusted until renewed."',
    spec: '§11 Heartbeat Protocol',
  },
  {
    num: 'vi.',
    title: 'Authority Freshness',
    body: 'Freshness is elapsed time, authority state, and consequence together. An authority publishes a signed state credential carrying a counter that only goes up, and any transition bumps it. A verifier that has seen the newer counter refuses a session voucher minted under the older one for a high-consequence action, even while its time-decay trust still passes. The comparison is local, so a disconnected verifier keeps working; the highest tier adds a live M-of-N co-sign read at the moment of the action.',
    spec: 'Authority Freshness',
  },
  {
    num: 'vii.',
    title: 'Post-Quantum Ready',
    body: 'Attach separate Data Integrity proofs to a credential, one Ed25519 and one ML-DSA-44, with an optional hash-based SLH-DSA proof, all signing the same JCS bytes. A verifier can require the proofs it wants, and no bespoke composite cryptosuite is needed.',
    spec: '§13 Crypto-Agility',
  },
  {
    num: 'viii.',
    title: 'Robots & Embodied Agents',
    body: 'A robot identity rooted in a TPM or secure element, physical limits enforced as cryptographic capability, and a kill-switch only an attested authority can trigger. One accountable identity carries across robot bodies, custody hands off cleanly between human and robot actors, and access to doors and chargers stays bounded and revocable, all in a tamper-evident record and post-quantum by default for a decade-long service life.',
    spec: 'Twenty-one robotics capabilities',
    href: '/robotics/',
  },
  {
    num: 'ix.',
    title: 'Agent Security & Accountability',
    body: 'A lethal-trifecta linter that refuses a capability set holding private data, untrusted input, and an exfiltration vector at once; signed tool descriptors with rug-pull detection; a tamper-evident audit trail; and a budget credential that checks a payment against an AP2 mandate or x402 challenge.',
    spec: 'Guards & Accountability',
  },
  {
    num: 'x.',
    title: 'Outcome Evidence',
    body: 'A verdict, prediction, or recommendation committed and signed before its outcome is known, then settled by a separate attestation that binds the real result back to it. A salted commitment keeps the call private until settlement, and verification rejects a backdated settlement, so an agent track record cannot be cherry-picked or rewritten after the fact.',
    spec: 'Outcome Evidence',
  },
  {
    num: 'xi.',
    title: 'Evidence-Backed Reputation',
    body: 'Reputation as a verifiable aggregate of signed receipts, the relying party attesting an action, a settled outcome, an authority recording a penalty, computed by a public deterministic function and keyed to the agent DID. A consumer recomputes the score from the receipts rather than trusting a server, with multi-dimensional scores, decay, threshold proofs that reveal nothing but the threshold, and disputes that exclude bad receipts.',
    spec: 'Reputation',
  },
  {
    num: 'xii.',
    title: 'Reach AI Agents by Identity',
    body: 'Agents move across hosts and clouds and rarely hold a stable domain or IP, but they always hold a key. Vouch reaches a peer by its identity, not its location. It prefers identity-first routing over UDNA (Universal DID-Native Addressing) and falls back to standard DNS and HTTPS when a peer is not on the overlay. The signed credential, liability attestations, and provenance cross the switch unchanged, so the trust properties hold whichever path the bytes take. Optional and aligned with the W3C UDNA Community Group.',
    spec: 'Hybrid Transport',
  },
  {
    num: 'xiii.',
    title: 'Drops Into Your Agent Framework',
    body: "One install extra per framework, so it signs each tool call in the stack you already use. pip install \"vouch-protocol[langchain]\" and [langgraph] sign tool calls and graph nodes, [crewai] adds supervisor-to-worker delegation that can only narrow authority, [a2a] binds an A2A Agent Card to a Vouch identity, and [goose] registers the Vouch MCP signer as an extension for Block's Goose agent. The receiving side runs one guard engine and one policy file, vouch-policy.json.",
    spec: 'Framework integrations',
    href: '/tools/',
  },
  {
    num: 'xiv.',
    title: 'One Guard, One Policy File',
    body: 'Every check on the receiving side runs one guard engine: MCP servers, FastAPI routes, Hasura webhooks, OpenAI tool calls and A2A agent cards all apply the same rules. One file, vouch-policy.json, says who may sign, what each caller may do and how fresh its trust must be, and it is read by the guards, the MCP signer, the validator, the sidecar and the media server. vouch policy check validates it before anything runs.',
    spec: 'Guards & policy',
    href: '/faq/#shield',
  },
];

const LANGUAGE_TILES = [
  {
    name: 'Python',
    install: 'pip install vouch-protocol',
    repoPath: 'vouch/',
    note: 'Reference SDK. Signer, verifier (sync and async), guards and policy file, KMS, reputation, revocation, cache, rate-limit, metrics, CLI. One install extra per integration. Its rules run on the Rust core, built into the package, with one ready-made wheel per platform.',
  },
  {
    name: 'TypeScript / Browser',
    install: 'npm install @vouch-protocol-official/core-wasm',
    repoPath: 'core/wasm/',
    note: 'The Rust core compiled to WebAssembly. Runs in browsers and Node.js. The TypeScript SDK (@vouch-protocol-official/sdk) runs its rules on this same core and installs it for you.',
  },
  {
    name: 'Go',
    install: 'docker run ghcr.io/vouch-protocol/sidecar:latest',
    repoPath: 'go-sidecar/',
    note: 'The one sidecar, for every language. A long-running daemon for the Identity Sidecar pattern, with an HTTP /sign endpoint, ed25519 and post-quantum signing, driven by a policy file. Its rules run on the Rust core, linked in through cgo. Ready-made binaries for Linux, macOS and Windows are on the sidecar-v* GitHub releases.',
  },
  {
    name: 'Swift (iOS / macOS)',
    install: 'https://github.com/vouch-protocol/vouch-swift',
    repoPath: 'sdks/swift/',
    note: 'Add via Swift Package Manager. Over the core via UniFFI, packaged as an XCFramework.',
  },
  {
    name: 'JVM (Java / Kotlin)',
    install: 'io.github.vouch-protocol:vouch-core',
    repoPath: 'sdks/jvm/',
    note: 'Gradle module. A plain Java class, plus the generated Kotlin binding.',
  },
  {
    name: '.NET',
    install: 'dotnet add package VouchProtocol.Core',
    repoPath: 'sdks/dotnet/',
    note: 'Over the C ABI via P/Invoke. NuGet package.',
  },
  {
    name: 'C / C++',
    install: 'header + prebuilt library',
    repoPath: 'sdks/cpp/',
    note: 'The C bindings shipped with the core, with a Makefile and CMake example.',
  },
  {
    name: 'Microcontrollers (Rust)',
    install: 'cargo add vouch-core --no-default-features --features alloc',
    repoPath: 'core/embedded-verify/',
    note: 'The core without the standard library, for the Raspberry Pi Pico and the ESP32-C3. It verifies credentials and checks grants and robot commands, with the time passed in.',
  },
];

const AI_ASSISTANTS = [
  {
    name: 'Claude Skill',
    note: 'A retrieval-grounded assistant that knows the specification, the SDKs, the conformance levels, and the compliance mappings. Runs on your own Claude subscription.',
  },
  {
    name: 'OpenAI Custom GPT',
    note: 'The same knowledge as a Custom GPT, for ChatGPT users.',
  },
  {
    name: 'Gemini Gem',
    note: 'The same knowledge as a Gemini Gem.',
  },
];

const STANDARDS = [
  { label: 'Verifiable Credentials 2.0', href: 'https://www.w3.org/TR/vc-data-model-2.0/' },
  { label: 'Data Integrity', href: 'https://www.w3.org/TR/vc-data-integrity/' },
  { label: 'DIDs', href: 'https://www.w3.org/TR/did-core/' },
  { label: 'Controlled Identifiers (Multikey)', href: 'https://www.w3.org/TR/controlled-identifiers/' },
  { label: 'BitstringStatusList', href: 'https://www.w3.org/TR/vc-bitstring-status-list/' },
  { label: 'RFC 8785 (JCS)', href: 'https://datatracker.ietf.org/doc/html/rfc8785' },
  { label: 'NIST FIPS 204 (ML-DSA)', href: 'https://csrc.nist.gov/pubs/fips/204/final' },
  { label: 'NIST FIPS 205 (SLH-DSA)', href: 'https://csrc.nist.gov/pubs/fips/205/final' },
  { label: 'C2PA', href: 'https://c2pa.org' },
];

const DISCONNECTED_EDGE = [
  {
    num: 'i.',
    title: 'Offline mutual authentication',
    body: 'Two spacecraft from different agencies or operators run a signed three-message handshake over an inter-satellite link and agree a bounded-trust session, with no round trip to a ground station. Trust anchors are exchanged ahead of time; the handshake itself needs no live registry.',
  },
  {
    num: 'ii.',
    title: 'Authority that travels with the craft',
    body: 'A short-lived, scope-bounded delegation lease and a scannable passport let a probe or rover prove what it is authorized to do and act on it while out of contact. Every credential is a plain eddsa-jcs-2022 Verifiable Credential, verifiable in the same second it is presented.',
  },
  {
    num: 'iii.',
    title: 'Revocation that is honest about time',
    body: 'A disconnected verifier cannot fetch a live revocation list, so it weighs the age of its last-synced snapshot against the consequence of the action: a routine beacon tolerates a stale view, a maneuver command does not, and every ambiguous state fails closed. Signed sensor frames prove provenance at the moment of capture.',
  },
];

export default function HomePage() {
  return (
    <>
      {/* Hero */}
      <section className="border-b border-rule">
        <div className="container-wide py-20 md:py-24 grid lg:grid-cols-[minmax(0,1fr)_400px] gap-12 lg:gap-14 items-start">
          <div>
            <div className="eyebrow mb-6">SDKs on every platform &middot; standards-aligned</div>
            <h1 className="font-serif font-semibold text-ink leading-[1.05] tracking-tight mb-6 max-w-[920px] text-[clamp(2.5rem,5.2vw,4rem)]">
              Cryptographic identity &amp; accountability for autonomous AI agents and robots.
            </h1>
            <p className="drop-cap text-[1.2rem] leading-snug text-ink-soft max-w-prose mb-8">
              The Vouch Protocol is an open standard specification for establishing continuous state
              verifiability of autonomous AI agents, a layer that sits beneath, and complements, agent
              identity and delegation specifications. Built on Verifiable Credentials, Data Integrity
              proofs, and Decentralized Identifiers, with one byte-exact core and SDKs for every major
              platform: web, mobile, JVM, .NET, and native, plus the Python, TypeScript, and Go references.
              The same credentials extend to robots and embodied agents, with hardware-rooted identity,
              enforceable physical limits, a tamper-evident black box, one accountable identity that
              carries across robot bodies, and bounded, revocable access to physical infrastructure like
              doors, elevators, and chargers. Agents can be reached by who they are, not where they are.
            </p>
            <div className="flex flex-wrap gap-3 items-center">
              <Link href="/faq/" className="btn-primary">Read the FAQ</Link>
              <Link href="/help/" className="btn-secondary">Browse guides</Link>
              <a
                href="https://github.com/vouch-protocol/vouch"
                target="_blank"
                rel="noopener noreferrer"
                className="btn-secondary"
              >
                View on GitHub
              </a>
            </div>
          </div>
          <SignFirstAction />
        </div>
      </section>

      {/* What brings you here? */}
      <section className="border-b border-rule">
        <div className="container-wide py-14">
          <PathChooser />
        </div>
      </section>

      {/* What the protocol provides */}
      <section className="border-b border-rule">
        <div className="container-wide py-20">
          <div className="section-heading">
            <span className="num">§ I</span>
            <h2>What the protocol provides</h2>
          </div>
          <p className="text-ink-soft max-w-prose mb-12 leading-relaxed">
            Capabilities that traditional API keys, OAuth tokens, and bearer credentials cannot provide
            for autonomous AI agents operating in regulated environments, now reaching from software
            agents to robots.
          </p>
          <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-10">
            {FEATURES.map((feature) => (
              <div key={feature.title} className="feature-card">
                <div className="eyebrow-faint mb-2">{feature.num}</div>
                <h3 className="font-serif font-semibold text-[1.25rem] mb-3 tracking-tight">{feature.title}</h3>
                <p className="text-ink-soft text-[0.95rem] leading-relaxed mb-3">{feature.body}</p>
                {feature.href ? (
                  <Link href={feature.href} className="font-mono text-burgundy text-[0.7rem] tracking-wider no-underline hover:underline">
                    {feature.spec} &rarr;
                  </Link>
                ) : (
                  <span className="font-mono text-burgundy text-[0.7rem] tracking-wider">{feature.spec}</span>
                )}
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Disconnected edge / space */}
      <section className="border-b border-rule">
        <div className="container-wide py-20">
          <div className="section-heading">
            <span className="num">§ II</span>
            <h2>At the disconnected edge, including space</h2>
          </div>
          <p className="text-ink-soft max-w-prose mb-6 leading-relaxed">
            In orbit, on the lunar surface, deep underground, under water, in a jammed or
            infrastructure-poor theater, a round trip to a home server is impossible or too slow to be
            part of a trust decision. Because a Vouch credential verifies entirely offline against
            pre-distributed anchors, two nodes can authenticate each other and exchange authority at
            the edge with no live connection home. Space is simply the most demanding instance of a
            general capability for denied, degraded, intermittent, and limited-connectivity (DDIL)
            environments, so the same primitives cover a satellite constellation, an ocean glider, an
            underground mine, and a tactical edge node alike.
          </p>
          <p className="text-ink-soft max-w-prose mb-12 leading-relaxed text-[0.9rem]">
            One honest caveat: offline trust is <em>enabled</em> by distributing trust anchors during a
            contact window, not by removing that step. Vouch makes the offline exchange sound and makes
            staleness explicit; it does not pretend a node can trust a peer it has never had any prior
            root for.
          </p>
          <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-10">
            {DISCONNECTED_EDGE.map((item) => (
              <div key={item.title} className="feature-card">
                <div className="eyebrow-faint mb-2">{item.num}</div>
                <h3 className="font-serif font-semibold text-[1.25rem] mb-3 tracking-tight">{item.title}</h3>
                <p className="text-ink-soft text-[0.95rem] leading-relaxed">{item.body}</p>
              </div>
            ))}
          </div>
          <div className="mt-10 flex flex-wrap gap-x-6 gap-y-2 items-baseline">
            <Link href="/robotics/" className="font-mono text-burgundy text-[0.7rem] tracking-wider no-underline hover:underline">
              ROBOTICS PRIMITIVES &rarr;
            </Link>
            <a
              href="https://github.com/vouch-protocol/vouch/blob/main/docs/dtn-bounded-staleness-revocation.md"
              target="_blank"
              rel="noopener noreferrer"
              className="font-mono text-burgundy text-[0.7rem] tracking-wider no-underline hover:underline"
            >
              DTN BOUNDED-STALENESS SPEC &rarr;
            </a>
            <a
              href="https://github.com/vouch-protocol/vouch/blob/main/examples/disconnected_exchange_demo.py"
              target="_blank"
              rel="noopener noreferrer"
              className="font-mono text-burgundy text-[0.7rem] tracking-wider no-underline hover:underline"
            >
              OFFLINE-EXCHANGE EXAMPLE &rarr;
            </a>
          </div>
        </div>
      </section>

      {/* One core, every platform */}
      <section className="border-b border-rule">
        <div className="container-wide py-20">
          <div className="section-heading">
            <span className="num">§ III</span>
            <h2>One core, every platform</h2>
          </div>
          <p className="text-ink-soft max-w-prose mb-12 leading-relaxed">
            One canonical Rust core does the cryptography once. Every SDK is a thin wrapper over it, so a
            credential signed on any platform verifies on every other, byte for byte (RFC 8785 JCS
            canonicalization). They all pass the same shared test vectors at <code>test-vectors/</code>.
          </p>
          <div className="grid md:grid-cols-3 gap-6">
            {LANGUAGE_TILES.map((lang) => (
              <div key={lang.name} className="border border-rule p-6 min-w-0">
                <h3 className="font-serif font-semibold text-[1.2rem] mb-3">{lang.name}</h3>
                <CodeBlock code={lang.install} className="text-[0.75rem] mb-3" />
                <p className="text-ink-soft text-[0.9rem] leading-relaxed mb-3">{lang.note}</p>
                <code className="font-mono text-burgundy text-[0.75rem] !bg-transparent !border-0 !p-0">{lang.repoPath}</code>
              </div>
            ))}
          </div>

          <div className="section-heading mt-20">
            <span className="num">§ III.b</span>
            <h2>An assistant that knows the protocol</h2>
          </div>
          <p className="text-ink-soft max-w-prose mb-12 leading-relaxed">
            The same specification, SDKs, and compliance mappings, packaged as a retrieval-grounded
            assistant for the tool you already use. It answers from the actual docs, not a guess.
          </p>
          <div className="grid md:grid-cols-3 gap-6">
            {AI_ASSISTANTS.map((a) => (
              <div key={a.name} className="border border-rule p-6 min-w-0">
                <h3 className="font-serif font-semibold text-[1.2rem] mb-3">{a.name}</h3>
                <p className="text-ink-soft text-[0.9rem] leading-relaxed">{a.note}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Standards */}
      <section className="border-b border-rule">
        <div className="container-wide py-20">
          <div className="section-heading">
            <span className="num">§ IV</span>
            <h2>Built on open standards</h2>
          </div>
          <p className="text-ink-soft max-w-prose mb-10 leading-relaxed">
            Vouch builds on existing widely-adopted open standards. No new cryptographic primitives are
            introduced where existing standards suffice.
          </p>
          <div className="flex flex-wrap gap-2">
            {STANDARDS.map((standard) => (
              <a
                key={standard.label}
                href={standard.href}
                target="_blank"
                rel="noopener noreferrer"
                className="font-mono text-[0.7rem] tracking-wider px-3 py-1.5 border border-rule hover:border-burgundy hover:text-burgundy text-ink-soft no-underline transition-colors"
              >
                {standard.label}
              </a>
            ))}
          </div>
        </div>
      </section>

      {/* Quick taste */}
      <section className="border-b border-rule">
        <div className="container-wide py-20">
          <div className="section-heading">
            <span className="num">§ V</span>
            <h2>A quick taste</h2>
          </div>
          <p className="text-ink-soft max-w-prose mb-8 leading-relaxed">
            One line makes an agent sign every tool call. The Python reference SDK wraps
            your tools with <code>sign_tools([...])</code> and verifies with{' '}
            <code>vouch.verify(...)</code>, and the same credential verifies byte-identically
            across every SDK, so pick your language.
          </p>
          <LangCodeBlock
            variants={[
              {
                label: 'Python',
                language: 'python',
                code: `# One line makes an agent sign every tool call.
# Run \`vouch init --yes\` once; identity is resolved automatically.
from vouch import sign_tools, verify, current_credential

def submit_claim(claim_id, amount):
    return charge_api(claim_id, amount)

# The one line: every call is signed in Python before it runs.
agent_tools = sign_tools([submit_claim])
agent_tools[0]("HC-001", 250)

# Verify on the receiving side, also one line.
ok, passport = verify(current_credential())
print(ok, passport.intent["action"])  # True submit_claim
`,
              },
              {
                label: 'TypeScript',
                language: 'typescript',
                code: `import { Signer, generateIdentity } from '@vouch-protocol-official/sdk';

const identity = await generateIdentity('agent.example.com');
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

console.log(signed.proof.proofValue); // z-base58-encoded Ed25519 signature
`,
              },
              {
                label: 'Go',
                language: 'go',
                code: `// The Go sidecar holds the key and signs over localhost HTTP,
// so the signing key never enters your agent's process.
// Start it with: VOUCH_KEY=ephemeral vouch-sidecar --did did:web:agent.example.com --policy vouch-policy.json --port 8877
// (the policy's rules say which actions this DID may sign: vouch policy init writes a starter)
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
)

func main() {
	body, _ := json.Marshal(map[string]any{
		"intent": map[string]string{
			"action":   "submit_claim",
			"target":   "claim:HC-001",
			"resource": "https://insurance.example.com/claims/HC-001",
		},
		"validSeconds": 300,
	})

	resp, _ := http.Post("http://localhost:8877/sign",
		"application/json", bytes.NewReader(body))
	defer resp.Body.Close()

	var signed map[string]any
	json.NewDecoder(resp.Body).Decode(&signed)
	fmt.Println(signed["proof"].(map[string]any)["proofValue"])
}
`,
              },
              {
                label: 'Swift',
                language: 'swift',
                code: `import VouchCore

// VouchCore wraps the one Rust core via UniFFI, so a credential
// verified on iOS matches the exact bytes from every other SDK.
let keys = try Vouch.generateEd25519()
let signed = try Vouch.sign(credentialJson, keys: keys)

let result = try Vouch.verify(
  signed, publicKey: keys.publicKey, now: "2026-04-26T10:02:00Z")
print(result)
`,
              },
              {
                label: 'Java',
                language: 'java',
                code: `import com.vouchprotocol.core.Vouch;

String kp = Vouch.generateEd25519();   // {seed_b64, public_b64, multikey, did_key}
String signed = Vouch.sign(
    credentialJson, seedB64, didKey + "#key-1", "2026-04-26T10:00:00Z");
boolean ok = Vouch.verifyProof(signed, publicB64);
`,
              },
              {
                label: 'C#',
                language: 'csharp',
                code: `using VouchProtocol.Core;

string kp = Vouch.GenerateEd25519();
string signed = Vouch.Sign(
    credentialJson, seedB64, didKey + "#key-1", "2026-04-26T10:00:00Z");
bool ok = Vouch.VerifyProof(signed, publicB64);
`,
              },
              {
                label: 'C',
                language: 'c',
                code: `#include "vouch_core.h"

// Returned strings are heap-allocated; free with vouch_string_free.
char *err = NULL;
char *res = vouch_verify_proof(signed_credential_json, public_key_b64, &err); // "true"/"false"
if (res) vouch_string_free(res); else vouch_string_free(err);
`,
              },
              {
                label: 'WASM',
                language: 'javascript',
                code: `import init, * as core from '@vouch-protocol-official/core-wasm';
await init(); // fetches the .wasm next to the module

const kp = JSON.parse(core.generateEd25519());
const signed = core.sign(JSON.stringify(credential),
  kp.seed_b64, kp.did_key + '#key-1', '2026-04-26T10:00:00Z');
const ok = core.verifyProof(signed, kp.public_b64);   // true
`,
              },
            ]}
          />
          <div className="mt-7 flex flex-col sm:flex-row sm:items-baseline gap-x-6 gap-y-3">
            <span className="eyebrow text-burgundy shrink-0">Quickstarts</span>
            <div className="flex flex-wrap gap-x-5 gap-y-2">
              {[
                { href: '/help/#quickstart-python', label: 'Python' },
                { href: '/help/#quickstart-typescript', label: 'TypeScript' },
                { href: '/help/#quickstart-go', label: 'Go' },
                { href: '/help/#quickstart-swift', label: 'Swift' },
                { href: '/help/#quickstart-jvm', label: 'Java / Kotlin' },
                { href: '/help/#quickstart-dotnet', label: '.NET' },
                { href: '/help/#quickstart-c', label: 'C / C++' },
                { href: '/help/#quickstart-wasm', label: 'WebAssembly' },
                { href: '/help/#microcontrollers', label: 'Microcontrollers' },
              ].map((q) => (
                <Link
                  key={q.href}
                  href={q.href}
                  className="font-mono uppercase text-[0.7rem] tracking-[0.14em] no-underline border-b border-transparent pb-0.5 text-ink-soft hover:text-burgundy hover:border-burgundy transition-colors"
                >
                  {q.label}
                </Link>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* CTA */}
      <section>
        <div className="container-wide py-20">
          <div className="border border-rule p-10 md:p-14 text-center">
            <h2 className="font-serif font-semibold text-[1.85rem] md:text-[2.25rem] mb-4 tracking-tight">
              Building an agent that must be accountable?
            </h2>
            <p className="text-ink-soft max-w-prose mx-auto mb-8 leading-relaxed">
              Start with the FAQ for concept clarity, jump into Help for hands-on quickstarts and
              deployment guides, or open an issue if you have a specific question.
            </p>
            <div className="flex flex-wrap gap-3 justify-center">
              <Link href="/faq/" className="btn-primary">Read the FAQ</Link>
              <Link href="/help/" className="btn-secondary">Browse guides</Link>
              <a
                href="https://discord.gg/mMqx5cG9Y"
                target="_blank"
                rel="noopener noreferrer"
                className="btn-secondary"
              >
                Join Discord
              </a>
            </div>
          </div>
        </div>
      </section>
    </>
  );
}
