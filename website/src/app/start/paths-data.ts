/**
 * The four "What brings you here?" paths. Everything a path page shows lives
 * here, so the copy is easy to edit in one place.
 *
 * video: leave it out until a real video exists. A path with no video renders
 * no video slot at all. Set it to { url, title }: a YouTube or Vimeo embed URL
 * renders in a frame, and a .mp4 or .webm file renders as a video player.
 */

import type { PathId } from '@/lib/visitor-path';

export type PathStep = {
  title: string;
  body: string;
  /** A copyable command, shown only when it helps. */
  command?: string;
};

export type PathLink = { label: string; href: string };

export type VisitorPathData = {
  id: PathId;
  /** The chooser card title, in the visitor's words. */
  choice: string;
  /** A few words under the card title. */
  hint: string;
  /** Short name for "Your path: ..." */
  short: string;
  /** Page heading. */
  heading: string;
  /** One short intro sentence. */
  intro: string;
  steps: [PathStep, PathStep, PathStep];
  tryLive: PathLink & { note: string };
  video?: { url: string; title: string };
  deeper: PathLink[];
};

export const PATHS: VisitorPathData[] = [
  {
    id: 'agents',
    choice: 'I build AI agents',
    hint: 'MCP, LangChain, CrewAI, A2A, the sidecar',
    short: 'AI agents',
    heading: 'Give your agent a key of its own.',
    intro: 'Your agent signs every tool call it makes, and the key stays out of the model’s reach.',
    steps: [
      {
        title: 'Install and make an identity',
        body: 'One package, then one command. vouch init makes the agent’s key and prints its DID, the name other services will check.',
        command: 'pip install vouch-protocol && vouch init',
      },
      {
        title: 'Sign every tool call in your framework',
        body: 'Each framework is one install extra: langchain, langgraph, crewai, openai (the OpenAI Agents SDK included) and a2a, among others. An MCP client such as Claude Desktop or Cursor connects to vouch-mcp-signer, and an MCP server checks every call with mcp-guard. For any other language, the signing sidecar holds the key in its own process.',
        command: 'pip install "vouch-protocol[langchain]"',
      },
      {
        title: 'Hand out narrow grants, then fence the agent',
        body: 'vouch delegate gives another agent part of what you may do, and each hop can only narrow it. vouch run starts the agent inside a fence the Linux kernel enforces, and --grant holds it to exactly what a signed grant allows.',
        command: 'vouch run -- python agent.py',
      },
    ],
    tryLive: {
      label: 'Try the delegation chain demo',
      href: '/demos/delegation/',
      note: 'Verify a grant chain in your browser, then watch a step outside the grant get refused.',
    },
    deeper: [
      { label: 'Framework integrations', href: '/help/#integrations' },
      {
        label: 'Your first protected MCP server, in ten minutes',
        href: 'https://github.com/vouch-protocol/vouch/blob/main/docs/lessons/first-protected-mcp-server.md',
      },
      { label: 'A protected MCP server', href: '/help/#protected-mcp-server' },
      { label: 'The signing sidecar', href: '/help/#sidecar-deployment' },
      { label: 'Delegation chains', href: '/help/#delegation-chains' },
      { label: 'Fencing an agent with vouch run', href: '/help/#fenced-run' },
      { label: 'Step-by-step onboarding', href: '/onboard/' },
      { label: 'Everything we have built', href: '/tools/' },
    ],
  },
  {
    id: 'devices',
    choice: 'I build robots or devices',
    hint: 'Raspberry Pi, Pico, ESP32-C3, robotics',
    short: 'Robots and devices',
    heading: 'Trust that reaches the physical world.',
    intro: 'A robot or a small device gets its own identity, and its commands can be checked even with no network.',
    steps: [
      {
        title: 'Start on a Raspberry Pi',
        body: 'There are ready-made wheels for 64-bit and 32-bit Raspberry Pi OS, so the install needs no compiler. It covers the Pi 2, 3, 4, 5 and Zero 2 W.',
        command: 'pip install vouch-protocol',
      },
      {
        title: 'Go smaller with the Rust core',
        body: 'The Rust core builds without the standard library for microcontrollers such as the Raspberry Pi Pico (RP2040) and the ESP32-C3. It verifies credentials and checks grant chains and robot commands, with the time passed in.',
        command: 'cargo add vouch-core --no-default-features --features alloc',
      },
      {
        title: 'Use the robotics profile',
        body: 'A hardware-rooted identity, physical limits checked before each move, a kill switch only an attested authority can trigger, and a scannable passport. Disconnected robots and spacecraft authenticate each other offline and weigh how old their revocation view is.',
        command: 'python examples/robotics_demo.py',
      },
    ],
    tryLive: {
      label: 'Try the robotics demos',
      href: '/demos/robotics/',
      note: 'Check robot commands and safety evidence with the real core, in your browser.',
    },
    deeper: [
      { label: 'Robotics overview', href: '/robotics/' },
      { label: 'Raspberry Pi setup', href: '/help/#raspberry-pi' },
      { label: 'Microcontrollers', href: '/help/#microcontrollers' },
      { label: 'Robotics getting started', href: '/help/#robotics-getting-started' },
      { label: 'Disconnected operations', href: '/help/#robotics-disconnected-ops' },
      { label: 'Robotics questions', href: '/faq/' },
    ],
  },
  {
    id: 'security',
    choice: 'I own security or compliance',
    hint: 'Post-quantum, kernel enforcement, audit',
    short: 'Security and compliance',
    heading: 'Decide what an agent must prove.',
    intro: 'Require the proofs you trust, hold each agent to a signed grant in the kernel, and keep a record you can check.',
    steps: [
      {
        title: 'Require post-quantum proofs',
        body: 'A credential can carry an Ed25519 proof and an ML-DSA-44 proof over the same bytes, plus an optional hash-based SLH-DSA proof. Name the proofs you require with credential.requireSuites in the policy file, and a credential without one of them is refused.',
        command: 'vouch init --add-post-quantum-key --slh-dsa',
      },
      {
        title: 'Hold the agent to a signed grant in the kernel',
        body: 'vouch run --grant loads kernel checks through the vouch-ebpf helper. Every file open, outbound connection and packet is checked against the grant, and --audit writes each decision as one line of JSON. Running SPIFFE? Guards in Python, TypeScript and Go read the caller’s SPIFFE ID from its TLS peer certificate.',
        command: 'vouch run --grant grant.json --grant-issuer did:key:z6Mk... -- python agent.py',
      },
      {
        title: 'Keep the record and map it to the rules',
        body: 'A tamper-evident audit trail records what each agent did. vouch history shows one agent’s records in one timeline and marks any edited record as failed. The compliance mapping and the conformance levels show where this meets the rules you answer to.',
        command: 'vouch history did:key:z6Mk...',
      },
    ],
    tryLive: {
      label: 'Try the Root of Trust demo',
      href: '/demos/root-of-trust/',
      note: 'Real signatures from the core in your browser, and a forged chain the verifier refuses on its own.',
    },
    deeper: [
      { label: 'Post-quantum proof sets', href: '/help/#hybrid-pq' },
      { label: 'Kernel enforcement from a grant', href: '/help/#fenced-run' },
      { label: 'SPIFFE bridge', href: '/help/#spiffe-bridge' },
      { label: 'Audit trails', href: '/help/#audit-trails' },
      { label: 'Compliance mapping', href: '/compliance/' },
      { label: 'Conformance levels', href: '/conformance/' },
      { label: 'Agent Trust Index', href: '/agent-trust-index/' },
    ],
  },
  {
    id: 'curious',
    choice: 'I’m just curious',
    hint: 'What this is, in plain words',
    short: 'Just curious',
    heading: 'What is Vouch Protocol?',
    intro: 'Vouch Protocol gives AI agents and robots a key of their own, so anyone can check what they did and who allowed it.',
    steps: [
      {
        title: 'See the problem',
        body: 'AI agents act for us, yet most cannot prove who they are or who put them in charge. The trust gap page explains it in plain words, with numbers from a scan of public agents.',
      },
      {
        title: 'Watch it work',
        body: 'Each action an agent takes is signed with its own key. Change one letter and the signature no longer checks out. The demos run real signatures right in your browser.',
      },
      {
        title: 'Ask anything',
        body: 'The FAQ answers the common questions in plain English. The Vouch Protocol AI Assistant answers the rest, and the blog explains the ideas one at a time.',
      },
    ],
    tryLive: {
      label: 'Open the demos',
      href: '/demos/',
      note: 'Every demo runs in your browser, with no sign-up.',
    },
    deeper: [
      { label: 'The trust gap', href: '/the-trust-gap/' },
      { label: 'FAQ', href: '/faq/' },
      { label: 'Ask the Vouch Protocol AI Assistant', href: '/ask/' },
      { label: 'Blog', href: '/blog/' },
      { label: 'About', href: '/about/' },
    ],
  },
];

export function getPath(id: string): VisitorPathData | undefined {
  return PATHS.find((p) => p.id === id);
}
