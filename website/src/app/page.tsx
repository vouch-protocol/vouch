import Link from 'next/link';
import CodeBlock from '@/components/CodeBlock';
import LangCodeBlock from '@/components/LangCodeBlock';
import PathChooser from '@/components/PathChooser';
import SignFirstAction from '@/components/SignFirstAction';
import ShareBlock from '@/components/ShareBlock';
import { SHARED_GEM_URL } from '@/lib/shared-gem';

type Benefit = {
  problem: string;
  title: string;
  body: string;
  seeHow: string;
  tryIt?: string;
};

const SWARM_POINTS = [
  'One limit for the whole swarm, however many agents it creates.',
  'Hit a limit, and only that kind of action stops. The rest carries on.',
  'Every copy traces back to its owner.',
];

const BENEFITS: Benefit[] = [
  {
    problem: 'Something goes wrong. Which agent did it?',
    title: 'Know which agent, or sub-agent, did it.',
    body: 'Every action carries the signature of the agent that took it, and the chain back to the person who allowed it.',
    seeHow: '/concepts/signing/',
    tryIt: '/demos/first-run/',
  },
  {
    problem: 'An agent gets full access for a small job.',
    title: 'Give just enough permission for the job.',
    body: 'An agent gets part of what you can do, for one task and one hour. A helper it hands work to gets even less, never more.',
    seeHow: '/concepts/delegation/',
    tryIt: '/demos/delegation/',
  },
  {
    problem: 'An agent spends money without permission.',
    title: 'Stop an action you didn\'t allow, before it happens.',
    body: "A call outside the agent's permission is refused before your tool does anything, with a plain reason.",
    seeHow: '/concepts/guards/',
    tryIt: '/demos/spending-limits/',
  },
  {
    problem: 'An agent goes beyond its limits.',
    title: "Take back an agent's permission when it goes too far.",
    body: 'Cancel it once, and each service that checks it says no once it has your updated list.',
    seeHow: '/concepts/revocation/',
    tryIt: '/demos/stop-an-agent/',
  },
  {
    problem: "A tricked prompt leaks the agent's key.",
    title: "Keep keys out of the AI's reach, and still let it sign.",
    body: 'A small helper beside the agent holds the key and signs for it. The model never sees the key.',
    seeHow: '/concepts/keys/',
    tryIt: '/demos/identity/',
  },
  {
    problem: 'An agent stops, and something else keeps using its name.',
    title: "Agents stay trusted only while they keep proving they're alive and still allowed.",
    body: 'The agent checks in every minute. If it goes quiet, its trust runs out on its own. If it is suspended, checks refuse it. This applies where your guard requires a live pass.',
    seeHow: '/concepts/heartbeats/',
    tryIt: '/demos/authority-freshness/',
  },
  {
    problem: 'No one can prove what the agent did, or who allowed it.',
    title: "A record of every action and permission that can't be faked or quietly changed.",
    body: 'Each entry is signed and linked to the one before it. Edit or delete one, and anyone who checks can see it.',
    seeHow: '/concepts/audit/',
    tryIt: '/demos/transparency-log/',
  },
  {
    problem: 'Adding security means rewriting your agent.',
    title: 'Works with what you already use.',
    body: 'LangChain, CrewAI, MCP, OpenAI tools and SDKs in eight languages. Add it without rewriting your agent.',
    seeHow: '/tools/',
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
    note: 'The one sidecar, for every language. A long-running daemon for the Identity Sidecar pattern, with an HTTP /sign endpoint, ed25519 and post-quantum signing, driven by a policy file. Its rules run on the Rust core, linked in through cgo. Ready-made binaries for Linux, macOS and Windows are on the sidecar-v* GitHub releases. The Go signer package is a full SDK too. New in sidecar 1.0.0: AgentIdentity, a guard with policy rules, guarded MCP calls and audit trails.',
  },
  {
    name: 'Swift (iOS / macOS)',
    install: 'https://github.com/vouch-protocol/vouch-swift',
    repoPath: 'sdks/swift/',
    note: 'Add via Swift Package Manager. Over the core via UniFFI, packaged as an XCFramework. New in 5.0.0: AgentIdentity, a guard with policy rules, guarded MCP calls, audit trails, signed media and robot checks.',
  },
  {
    name: 'JVM (Java / Kotlin)',
    install: 'implementation("io.github.vouch-protocol:vouch-core:5.1.1")',
    repoPath: 'sdks/jvm/',
    note: 'On Maven Central, for Java 21 or later. Plain Java classes, plus the generated Kotlin binding (with 5.1.1, set uniffi.component.vouch_core.libraryOverride to vouch_core_uniffi; the next release finds it by itself). New in 5.0.0: AgentIdentity, a guard with policy rules, guarded MCP calls, audit trails, signed media and robot checks.',
  },
  {
    name: '.NET',
    install: 'dotnet add package VouchProtocol.Core',
    repoPath: 'sdks/dotnet/',
    note: 'Over the C ABI via P/Invoke. NuGet package. New in 5.0.0: AgentIdentity, a guard with policy rules, guarded MCP calls, audit trails, signed media and robot checks.',
  },
  {
    name: 'C / C++',
    install: 'header + prebuilt library',
    repoPath: 'sdks/cpp/',
    note: 'The C bindings shipped with the core, with a Makefile and CMake example. New in 5.0.0: in C++, vouch::AgentIdentity and vouch::Guard, with policy rules, guarded MCP calls and audit trails.',
  },
  {
    name: 'Rust',
    install: 'cargo add vouch-core --features sdk',
    repoPath: 'core/vouch-core/',
    note: 'The shared core every SDK runs on. The sdk feature (new in 5.0.0) adds AgentIdentity, a guard with policy rules, guarded MCP calls and audit trails.',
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
    note: 'A retrieval-grounded AI assistant that knows the specification, the SDKs, the conformance levels, and the compliance mappings. Runs on your own Claude subscription.',
  },
  {
    name: 'OpenAI Custom GPT',
    note: 'The same knowledge as a Custom GPT, for ChatGPT users.',
  },
  {
    name: 'Gemini Gem',
    note: 'The same knowledge as a Gemini Gem.',
    href: SHARED_GEM_URL,
    hrefLabel: 'Open the shared Gem →',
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
              Know which AI agent did what, and who allowed it.
            </h1>
            <p className="drop-cap text-[1.2rem] leading-snug text-ink-soft max-w-prose mb-8">
              Vouch Protocol gives every AI agent and robot an identity it can prove, and signs what it
              does. So anyone can check who acted, on whose authority, and whether it was allowed. It is
              an open standard, with one core and SDKs for every major language.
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

      {/* Swarms */}
      <section className="border-b border-rule bg-parchment-warm" aria-labelledby="swarms-band">
        <div className="container-wide py-14 md:py-16">
          <div className="eyebrow mb-4">Swarms of agents</div>
          <h2
            id="swarms-band"
            className="font-serif font-semibold text-ink leading-[1.15] tracking-tight mb-4 max-w-[820px] text-[clamp(1.6rem,3vw,2.2rem)]"
          >
            Approve the job once. Every helper stays inside it.
          </h2>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose mb-8">
            You write one job card, or check a draft made from your prompt, and read it in ten seconds. Your agent and every helper it makes share
            one set of limits.
          </p>
          <ul className="grid gap-x-10 gap-y-6 sm:grid-cols-3 max-w-[960px] mb-8">
            {SWARM_POINTS.map((point) => (
              <li key={point} className="border-t border-rule pt-4 font-serif text-ink text-[1.08rem] leading-snug">
                {point}
              </li>
            ))}
          </ul>
          <div className="flex flex-wrap gap-x-6 gap-y-3 items-center">
            <Link href="/demos/job-card/" className="btn-primary">
              Make a job card &rarr;
            </Link>
            <Link href="/concepts/swarms/" className="text-burgundy no-underline border-b border-burgundy">
              See how it works
            </Link>
          </div>
          <p className="text-ink-soft text-[1.02rem] leading-relaxed max-w-prose mt-8">
            <span className="font-semibold text-ink">Long sessions.</span> Heartbeats keep trust live while the agent works. The job card keeps it inside the job. An agent that works all night stays trusted
            all night, and you can stop it in the middle.{' '}
            <Link href="/concepts/long-sessions/" className="text-burgundy no-underline border-b border-burgundy">
              Long sessions
            </Link>
          </p>
        </div>
      </section>

      {/* What it does for you */}
      <section className="border-b border-rule">
        <div className="container-wide py-20">
          <div className="section-heading">
            <span className="num">&sect; I</span>
            <h2>What it does for you</h2>
          </div>
          <p className="text-ink-soft max-w-prose mb-12 leading-relaxed">
            Start with the problem you know. Each one links to a short explainer, and most to a demo
            you can try in your browser.
          </p>
          <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-x-10 gap-y-12">
            {BENEFITS.map((b) => (
              <div key={b.title} className="border-t border-rule pt-5 flex flex-col">
                <p className="font-serif italic text-ink-soft text-[1rem] leading-snug mb-3">{b.problem}</p>
                <h3 className="font-serif font-semibold text-[1.2rem] leading-snug mb-3 tracking-tight">{b.title}</h3>
                <p className="text-ink-soft text-[0.95rem] leading-relaxed mb-4">{b.body}</p>
                <div className="mt-auto flex flex-wrap gap-x-5 gap-y-2 text-[0.9rem]">
                  <Link href={b.seeHow} className="text-burgundy no-underline border-b border-burgundy">
                    See how
                  </Link>
                  {b.tryIt ? (
                    <Link href={b.tryIt} className="text-burgundy no-underline border-b border-burgundy">
                      Try it
                    </Link>
                  ) : null}
                </div>
              </div>
            ))}
          </div>
          <div className="mt-14 flex flex-wrap gap-x-8 gap-y-3 text-[0.95rem]">
            <Link href="/robotics/" className="text-burgundy no-underline border-b border-burgundy">
              The same, for robots &rarr;
            </Link>
            <Link href="/capabilities/" className="text-burgundy no-underline border-b border-burgundy">
              For engineers: every capability in detail &rarr;
            </Link>
          </div>
        </div>
      </section>

      {/* What brings you here? */}
      <section className="border-b border-rule">
        <div className="container-wide py-14">
          <PathChooser />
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
            part of a trust decision. Because a Vouch Protocol credential verifies entirely offline against
            pre-distributed anchors, two nodes can authenticate each other and exchange authority at
            the edge with no live connection home. Space is simply the most demanding instance of a
            general capability for denied, degraded, intermittent, and limited-connectivity (DDIL)
            environments, so the same primitives cover a satellite constellation, an ocean glider, an
            underground mine, and a tactical edge node alike.
          </p>
          <p className="text-ink-soft max-w-prose mb-12 leading-relaxed text-[0.9rem]">
            One honest caveat: offline trust is <em>enabled</em> by distributing trust anchors during a
            contact window, not by removing that step. Vouch Protocol makes the offline exchange sound and makes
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
            <h2>An AI assistant that knows the protocol</h2>
          </div>
          <p className="text-ink-soft max-w-prose mb-12 leading-relaxed">
            The same specification, SDKs, and compliance mappings, packaged as a retrieval-grounded
            AI assistant for the tool you already use. It answers from the actual docs, not a guess.
          </p>
          <div className="grid md:grid-cols-3 gap-6">
            {AI_ASSISTANTS.map((a) => (
              <div key={a.name} className="border border-rule p-6 min-w-0">
                <h3 className="font-serif font-semibold text-[1.2rem] mb-3">{a.name}</h3>
                <p className="text-ink-soft text-[0.9rem] leading-relaxed">{a.note}</p>
                {a.href && (
                  <a
                    href={a.href}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-block mt-3 text-[0.9rem] text-burgundy no-underline border-b border-burgundy"
                  >
                    {a.hrefLabel}
                  </a>
                )}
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
            Vouch Protocol builds on existing widely-adopted open standards. No new cryptographic primitives are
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
          <p className="text-ink-soft max-w-prose mb-8 leading-relaxed">
            Starting from nothing? <code>vouch onboard --quick</code> sets up an identity, a list of
            what your agent may do, a check for your server and a heartbeat, without asking you
            anything. It comes with <code>pip install vouch-protocol</code>.
          </p>
          <LangCodeBlock
            variants={[
              {
                label: 'Python',
                language: 'python',
                code: `# One line makes an agent sign every tool call.
# Run \`vouch init --yes\` once; identity is resolved automatically.
from vouch import AgentIdentity, sign_tools, current_credential

def submit_claim(claim_id, amount):
    return charge_api(claim_id, amount)

# The one line: every call is signed in Python before it runs.
agent_tools = sign_tools([submit_claim])
agent_tools[0]("HC-001", 250)

# Check it. This machine knows both of its own public keys.
# Another machine is given both: the Ed25519 one and the ML-DSA one.
ok, passport = AgentIdentity.load().verify(current_credential())
print(ok, passport.intent["action"])  # True submit_claim
`,
              },
              {
                label: 'TypeScript',
                language: 'typescript',
                code: `import { AgentIdentity } from '@vouch-protocol-official/sdk';

// A new identity holds both keys: Ed25519 and ML-DSA-44.
const agent = await AgentIdentity.create('agent.example.com');

// sign takes the intent directly (action, target, resource).
const signed = await agent.signer.sign({
  intent: {
    action: 'submit_claim',
    target: 'claim:HC-001',
    resource: 'https://insurance.example.com/claims/HC-001',
  },
  validSeconds: 300,
});

console.log(signed.proof); // two proofs: Ed25519 and ML-DSA-44
`,
              },
              {
                label: 'Go',
                language: 'go',
                code: `// The Go sidecar holds the key and signs over localhost HTTP,
// so the signing key never enters your agent's process.
// Start it with: VOUCH_KEY=ephemeral vouch-sidecar --did did:web:agent.example.com --policy vouch-policy.json --port 8877
// (the policy's rules say which actions this DID may sign: vouch policy init --signer writes one)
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

	resp, err := http.Post("http://localhost:8877/sign",
		"application/json", bytes.NewReader(body))
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()

	var signed map[string]any
	json.NewDecoder(resp.Body).Decode(&signed)
	// Two proofs by default: Ed25519 and ML-DSA-44.
	for _, p := range signed["proof"].([]any) {
		fmt.Println(p.(map[string]any)["cryptosuite"])
	}
}
`,
              },
              {
                label: 'Swift',
                language: 'swift',
                code: `import VouchCore

// VouchCore wraps the one Rust core via UniFFI, so a credential
// verified on iOS matches the exact bytes from every other SDK.
// sign adds an Ed25519 proof and a post-quantum proof.
let agent = try AgentIdentity.create()
let signed = try agent.sign(
  action: "read", target: "crm", resource: "https://crm.example.com/customers/7")

print(try agent.verify(signed))
`,
              },
              {
                label: 'Java',
                language: 'java',
                code: `import com.vouchprotocol.core.Vouch;

String kp = Vouch.generateEd25519();   // {seed_b64, public_b64, multikey, did_key}
String signed = Vouch.attachProof(
    credentialJson, seedB64, didKey + "#key-1", "2026-04-26T10:00:00Z");
boolean ok = Vouch.verifyProof(signed, publicB64);
`,
              },
              {
                label: 'C#',
                language: 'csharp',
                code: `using VouchProtocol.Core;

string kp = Vouch.GenerateEd25519();
string signed = Vouch.AttachProof(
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
const signed = core.attachProof(JSON.stringify(credential),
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
                { href: '/help/#quickstart-5-minutes', label: '5 minutes' },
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

      <ShareBlock title="Vouch Protocol: identity and accountability for AI agents" path="/" />
    </>
  );
}
