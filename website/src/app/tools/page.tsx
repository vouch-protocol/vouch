import Link from 'next/link';
import type { Metadata } from 'next';
import CodeBlock from '@/components/CodeBlock';
import { SHARED_GEM_URL } from '@/lib/shared-gem';

export const metadata: Metadata = {
    title: 'Tools',
    description:
        'Everything Vouch Protocol gives you: a command line, a standalone MCP server, SDKs in every major language, packages for your AI tools, trust primitives for robots and embodied agents, media provenance, a GitHub gatekeeper, and the Agent Trust Index.',
};

type Tool = {
    name: string;
    blurb: string;
    start?: string;
    href?: string;
    hrefLabel?: string;
    external?: boolean;
    secondary?: { label: string; href: string };
    tag?: string;
};

type Group = {
    eyebrow: string;
    title: string;
    intro: string;
    tools: Tool[];
};

// Opens a new GitHub discussion with the title and a first line filled in.
const ASK_FOR_GPT_URL =
    'https://github.com/vouch-protocol/vouch/discussions/new?category=ideas&title=Shared%20Vouch%20Protocol%20GPT&body=' +
    encodeURIComponent('I would like a ready-made Vouch Protocol GPT that I can open in ChatGPT.\n\nWhat I want to use it for: ');

const GROUPS: Group[] = [
    {
        eyebrow: 'Command line',
        title: 'Things you can run today',
        intro: 'Install once with pip install vouch-protocol, then use any of these.',
        tools: [
            {
                name: 'vouch onboard',
                blurb: 'Six guided steps that set up an identity, a list of what the agent may do, a check for your server and a heartbeat. With --quick it asks nothing and takes every recommended answer.',
                start: 'vouch onboard --quick',
                href: '/onboard/',
                hrefLabel: 'Getting started →',
            },
            {
                name: 'vouch git',
                blurb: 'Sign every git commit cryptographically. One command sets it up, then it is automatic, and your repo gets a verified badge.',
                start: 'vouch git init',
            },
            {
                name: 'vouch scan',
                blurb: 'Find leaked Vouch Protocol keys in your code before they ship: a private key in a file, a seed in an env var, a post-quantum key, a recovery share. The report is safe to share, because each key shows as [hidden], and a build stops when it finds one.',
                start: 'vouch scan .',
            },
            {
                name: 'vouch sign and verify',
                blurb: 'Sign any payload and verify it from the command line.',
                start: 'vouch sign "hello"',
            },
            {
                name: 'vouch connect',
                blurb: 'Use a protected MCP server (such as one for your files or GitHub) from Codex, Claude Code or any MCP client. It signs each tool call on its way out, under the grant VOUCH_GRANT names, and shows you what each tool will be signed for. The AI assistant never touches a credential.',
                start: 'VOUCH_GRANT=grant.json vouch connect https://tools.example.org/mcp --save',
                href: '/concepts/connect/',
                hrefLabel: 'How it works →',
            },
            {
                name: 'vouch delegate',
                blurb: 'Give another agent part of what you may do, for a set time. --max-spend caps what each action may spend, and --status-list lets you take the grant back on every server at once.',
                start: 'vouch delegate --to AGENT_DID --action read --resource reports --valid-for 8h --out grant.json',
            },
            {
                name: 'vouch revoke',
                blurb: 'Stop an agent, or one grant, at your server from its next call on, with no restart. --undo lets it in again. From code, guard.revoke does the same, in every SDK.',
                start: 'vouch revoke did:key:z6Mk...',
                href: '/concepts/revocation/',
                hrefLabel: 'How it works →',
            },
            {
                name: 'vouch sidecar',
                blurb: 'Keep the signing key in a separate local process. Your agent asks it to sign each action and never holds the key. This starts the Go sidecar.',
                start: 'vouch sidecar --policy vouch-policy.json',
            },
            {
                name: 'vouch policy',
                blurb: 'Write a starter policy file, or check one and see exactly what it will allow. Every guard, the MCP signer, the vitals service and the sidecar read it.',
                start: 'vouch policy check',
            },
            {
                name: 'vouch run',
                blurb: 'Start an agent inside a fence the Linux kernel enforces. It can reach its workspace and the paths you add, and never the folder that holds your keys. Add --grant and the kernel also holds it to what a signed grant allows.',
                start: 'vouch run -- python agent.py',
            },
            {
                name: 'vouch run --grant',
                blurb: 'Kernel enforcement from a signed grant. A small helper, vouch-ebpf, loads eBPF checks that hold every file open, create, remove and rename, every outbound connection and every packet the agent sends to what the grant lists. Anything else is refused, and --audit writes each decision as one line of JSON. Label the entries private_data, untrusted_input and exfiltration, and the agent may hold any two in one run: the step that would add the third is refused.',
                start: 'vouch run --grant grant.json --grant-issuer did:key:z6Mk... -- python agent.py',
                href: '/help/#fenced-run',
                hrefLabel: 'The guide →',
            },
            {
                name: 'Post-quantum proof sets',
                blurb: 'Signed calls, grants, job cards and robot credentials carry two signatures by default, Ed25519 and ML-DSA. Helper calls under a job card carry one. --slh-dsa adds a hash-based SLH-DSA key (FIPS 205) for an optional third proof. A verifier names the proofs it requires with requireSuites in the policy file.',
                start: 'vouch init --add-post-quantum-key --slh-dsa',
                href: '/help/#hybrid-pq',
                hrefLabel: 'The guide →',
            },
            {
                name: 'vouch media',
                blurb: 'Sign images so their origin can be verified, with C2PA support.',
                start: 'vouch media sign photo.jpg',
            },
            {
                name: 'vouch attribute',
                blurb: 'Separate who wrote which line. When an AI assistant and a human both edit a file, it records the lines the AI wrote under the AI key and the lines you wrote under yours, so when a line causes an incident you can prove which of you wrote it.',
                start: 'vouch attribute blame app.py',
            },
            {
                name: 'vouch history',
                blurb: 'See everything your machine keeps about one agent in one timeline: its audit trail, flight recorder, grants and vitals service records. Each record is checked, and an edited one is marked FAILED, never hidden.',
                start: 'vouch history did:key:z6Mk...',
            },
            {
                name: 'Your first guarded server',
                blurb: 'A notebook you can run, step by step: start a guarded MCP server with customer tools, call a tool in one line and see it allowed, see an unsigned or wrong call refused, then give a helper a smaller permission and see it stay inside it.',
                start: 'jupyter notebook examples/notebooks/01-first-guarded-server.ipynb',
            },
            {
                name: 'Five-minute quickstart',
                blurb: 'Sign an action, check it, and see a tampered one refused, on your own machine in a few minutes.',
                start: "vouch init\npython examples/quickstart_5min.py",
                href: '/help/#quickstart-5-minutes',
                hrefLabel: 'The guide →',
            },
            {
                name: 'vouch job',
                blurb: 'Give an agent one job card: what it may do freely, so many times, or only after asking you. You read it and say yes, and the agent and every helper it makes share those limits.',
                start: 'vouch job "Look up 20 customers" --tools tools.json -- python agent.py',
                href: '/help/#job-cards',
                hrefLabel: 'The guide →',
            },
            {
                name: 'vouch trifecta',
                blurb: 'Check a set of abilities before you give it to an agent. It fails when one agent could read private data, read text from strangers and send data out.',
                start: 'vouch trifecta --scopes read_email,browse_web,send_email',
                href: '/demos/trifecta/',
                hrefLabel: 'Try it in your browser →',
            },
            {
                name: 'vouch grade',
                blurb: 'Grade how a domain publishes its agent identity, with an optional badge for your site.',
                start: 'vouch grade agent.example.com',
            },
        ],
    },
    {
        eyebrow: 'For your agents',
        title: 'Give an agent an identity and keep it honest',
        intro: 'The runtime pieces that let an agent prove who it is and stay within its bounds.',
        tools: [
            {
                name: 'MCP signer',
                blurb: 'A standalone Model Context Protocol server. Any MCP client (Claude Desktop, Cursor, any agent) can create an identity, sign and verify credentials, scan for leaked keys, and decode DIDs, with no extra setup. It reads the same policy file as every guard.',
                start: 'pip install vouch-mcp-signer\nvouch-mcp-signer',
            },
            {
                name: 'Media server',
                blurb: 'A standalone HTTP service (port 21001) for media: C2PA image signing, QR badge overlay, and audio watermarking, behind a simple sign and verify API.',
                start: 'vouch media serve',
            },
            {
                name: 'Identity Sidecar',
                blurb: 'Holds signing keys outside the model context, so a prompt injection cannot read or misuse them. One Go binary serves every language, and a policy file says what it may sign. Ready-made binaries for Linux, macOS and Windows come with every sidecar release, and vouch sidecar downloads and checks the right one for you.',
                start: 'vouch sidecar --policy vouch-policy.json',
            },
            {
                name: 'Guards and the policy file',
                blurb: 'One guard engine checks every tool call against your rules before it runs, like a customs officer at the door. MCP servers, FastAPI routes, Hasura webhooks, OpenAI tool calls and A2A agent cards all read one file, vouch-policy.json. vouch policy check validates it.',
                start: 'vouch policy init --root yourcompany.com',
            },
            {
                name: 'SPIFFE bridge',
                blurb: 'Already run SPIFFE or SPIRE? The agent signs a binding to the workload it runs as, and the guard refuses a credential that arrives from any other workload. In all eight SDKs. Given the trust bundle of each trust domain you accept, the guard reads the caller’s SPIFFE ID from its TLS certificate itself (new in 5.0.0 for Rust, C++, .NET, Java and Swift).',
                start: 'pip install "vouch-protocol[spiffe]"',
            },
            {
                name: 'OpenTelemetry traces',
                blurb: 'Sign, verify and guard decisions as spans in your own traces, with the reason for every refusal. No call arguments or keys ever go on a span. In all eight SDKs and the Go sidecar.',
                start: 'pip install "vouch-protocol[tracing]"',
            },
            {
                name: 'Continuous trust',
                blurb: 'Heartbeats and live passes, so trust is a live signal that has to be renewed, not a badge issued once and trusted forever.',
            },
            {
                name: 'Authority freshness',
                blurb: 'A signed authority state with a counter that only goes up. The instant a mandate is suspended the counter moves, and a verifier that has seen the new one refuses a live pass minted under the old one for a high-consequence action, even while its time-decay trust still passes. This applies where the guard requires a live pass. The check is a local comparison, and the highest tier adds a live M-of-N co-sign read at the moment of the action.',
            },
            {
                name: 'Outcome evidence',
                blurb: "Commit an agent's verdict or prediction before the result is known, then settle it later against what actually happened. A salted commitment keeps the call private until settlement, and a backdated settlement is rejected, so a track record cannot be cherry-picked. The settler can be a neutral third party.",
                start: 'python examples/accountability_demo.py',
            },
            {
                name: 'Evidence-backed reputation',
                blurb: "Reputation built from signed receipts, a relying party attesting an action, a settled outcome, an authority recording a penalty, scored by a public deterministic function. A consumer recomputes the score from the receipts rather than trusting a server. Includes multi-dimensional scores, threshold proofs that reveal nothing but the threshold, and disputes that drop bad receipts.",
                start: 'python examples/reputation_demo.py',
            },
            {
                name: 'Job cards and swarms',
                blurb: 'One card the owner signs holds the limits for a whole family of agents. Hit a limit and that kind of action stops, while the rest carries on. Watch the family live, pause one, or stop them all.',
                start: 'pip install "vouch-protocol[vitals]"',
                href: '/concepts/swarms/',
                hrefLabel: 'How swarms work →',
            },
            {
                name: 'Spending limits',
                blurb: 'A signed budget with limits per payment, per day, per month and per payee. Each payment is checked and counted before money moves.',
                start: 'python examples/budget_payment_demo.py',
                href: '/demos/spending-limits/',
                hrefLabel: 'Try it in your browser →',
            },
            {
                name: 'Payment checks for AP2 and x402',
                blurb: 'Hold an AP2 style payment mandate or an x402 payment requirement to the budget: amount, currency, payee and payer all have to fit.',
                start: 'python examples/budget_payment_demo.py',
                href: '/demos/payment-checks/',
                hrefLabel: 'Try it in your browser →',
            },
            {
                name: 'Tool governor',
                blurb: 'Sits between an agent and its tools. It takes orders only from the owner’s signed words, gives short permissions for one task, and each tool checks every call.',
                start: 'pip install "vouch-protocol[governor]"',
                href: '/demos/tool-governor/',
                hrefLabel: 'Try it in your browser →',
            },
            {
                name: 'Rules in code',
                blurb: 'Write the same rules as vouch-policy.json in your own program, in any of the eight languages.',
                start: 'pip install vouch-protocol',
                href: '/help/#rules-in-code',
                hrefLabel: 'The guide →',
            },
            {
                name: 'AAT tokens',
                blurb: 'Work with Attenuating Authorization Tokens, an IETF draft for passing on narrower permissions. Verify them and count them under a job card.',
                href: 'https://github.com/vouch-protocol/vouch/tree/main/integrations/aat',
                hrefLabel: 'On GitHub →',
            },
            {
                name: 'Amnesia egress records',
                blurb: 'Turn a decision made by Amnesia, about what may leave your machine, into a signed record you can check later.',
                start: 'pip install vouch-protocol',
            },
        ],
    },
    {
        eyebrow: 'Robots and embodied agents',
        title: 'Trust that reaches into the physical world',
        intro: 'The same Verifiable Credentials, extended to robots: a hardware-rooted identity, signed model and safety provenance, and physical limits enforced as capability. Built, tested, and shipped in vouch.profiles.robotics.',
        tools: [
            {
                name: 'Hardware-rooted identity',
                blurb: "A robot's signing key bound to a TPM or secure element, in a credential carrying make, model, and serial, so an identity cannot be cloned onto other hardware.",
                href: '/robotics/',
                hrefLabel: 'The robotics page →',
            },
            {
                name: 'Model and safety provenance',
                blurb: 'A signed record of the model, weights hash, and safety policy a robot runs, re-signed on every over-the-air update, so you can prove what was running at any past moment.',
            },
            {
                name: 'Physical capability scope',
                blurb: 'Limits enforced as cryptographic capability: max force, max speed, a lower speed near people, and allowed zones, checked before each actuation. A delegated scope can only narrow its parent.',
            },
            {
                name: 'Robot-to-robot handshake',
                blurb: 'Two robots from different fleets authenticate and agree a bounded-trust session over three signed messages, cooperating only within the intersection of what each offers.',
            },
            {
                name: 'Black box and kill switch',
                blurb: 'An encrypted, tamper-evident flight recorder, plus a kill-switch credential that proves who issued the emergency stop and lets only an attested authority trigger it.',
            },
            {
                name: 'Scannable robot passport',
                blurb: "A signed passport in a QR or NFC tag, so anyone can check a robot's owner, authorized actions, and standing offline, with no network call.",
                start: 'python examples/robotics_demo.py',
            },
        ],
    },
    {
        eyebrow: 'Framework integrations',
        title: 'Drop Vouch Protocol into the framework you already use',
        intro: 'One install extra per framework. Each signs the tool calls your agent makes, with optional delegation back to a human principal.',
        tools: [
            { name: 'LangChain', blurb: 'A LangChain tool that signs each tool call before it leaves the agent.', start: 'pip install "vouch-protocol[langchain]"' },
            { name: 'LangGraph', blurb: 'Signs LangGraph tool calls and graph nodes, so a signed trail runs across the whole graph.', start: 'pip install "vouch-protocol[langgraph]"' },
            { name: 'CrewAI', blurb: 'A CrewAI tool, with supervisor-to-worker delegation that can only narrow authority, never widen it.', start: 'pip install "vouch-protocol[crewai]"' },
            { name: 'Gemini Robotics-ER 2', blurb: "Checks every robot tool call against the robot's signed grant before it moves, with a person's approval for risky steps and a record of each decision. In all eight SDKs.", start: 'pip install "vouch-protocol[gemini-robotics]"' },
            { name: 'A2A', blurb: 'Binds an A2A (Agent2Agent) Agent Card to a Vouch Protocol identity, so two agents can verify each other before they collaborate.', start: 'pip install "vouch-protocol[a2a]"' },
            { name: 'Goose', blurb: "Registers the Vouch Protocol MCP signer as an extension for Block's Goose agent, so a Goose session can sign and verify out of the box.", start: 'pip install "vouch-protocol[goose]"' },
            { name: 'OpenAI', blurb: 'Signs the tool calls an OpenAI agent makes, so each function call carries a verifiable identity. Works with the OpenAI SDK function calling (Chat Completions and the Responses API) and the OpenAI Agents SDK.', start: 'pip install "vouch-protocol[openai]"' },
            { name: 'Microsoft Agent Framework', blurb: 'Signs each tool call before it runs, with a middleware that also covers the tools of MCP servers. A call that cannot be signed does not run.', start: 'pip install "vouch-protocol[agent-framework]"' },
            { name: 'Pydantic AI', blurb: 'A signed toolset for your functions, or a wrapper around any toolset, an MCP server included.', start: 'pip install "vouch-protocol[pydantic-ai]"' },
            { name: 'AWS Strands Agents', blurb: 'Signed tools, or a tool-stage middleware that signs every call, MCP client tools included.', start: 'pip install "vouch-protocol[strands]"' },
            { name: 'LlamaIndex', blurb: 'Signs function tools, query engine tools and MCP tools, on both the sync and the async path.', start: 'pip install "vouch-protocol[llama-index]"' },
            { name: 'Claude Agent SDK', blurb: 'Signs your own tools, or every tool call through a PreToolUse hook that denies any call it cannot sign.', start: 'pip install "vouch-protocol[claude-agent-sdk]"' },
            { name: 'Mastra and the Vercel AI SDK', blurb: 'In TypeScript, signMastraTools and signAiSdkTools sign each tool before it runs and hand the tool its credential.', start: 'npm install @vouch-protocol-official/sdk' },
            { name: 'MLflow', blurb: 'Signs an MLflow model artifact at registration time, bound to a content digest so any change to the weights breaks the signature.', start: 'pip install "vouch-protocol[mlflow]"' },
            { name: 'safetensors', blurb: 'Embeds a credential in a .safetensors header, complementary to OpenSSF Model Signing, so a model carries who produced it.', start: 'pip install "vouch-protocol[safetensors]"' },
            { name: 'MCP server guard', blurb: 'Change one import and every tool on your MCP server checks a credential before it runs. In Python it is vouch.guard.mcp; in TypeScript it is the mcp-guard package. It works with MCP 1.x and with the newest MCP, 2.x.', start: 'npm install @vouch-protocol-official/mcp-guard' },
            {
                name: 'AutoGen',
                blurb: 'Signs every tool you register with AutoGen before it runs.',
                start: 'pip install "vouch-protocol[autogen]"',
            },
            {
                name: 'AutoGPT',
                blurb: 'Signs your AutoGPT commands before they run.',
                start: 'pip install vouch-protocol',
            },
            {
                name: 'Google ADK',
                blurb: 'Signs each tool call of a Google Agent Development Kit agent, and refuses a call it cannot sign.',
                start: 'pip install "vouch-protocol[adk]"',
            },
            {
                name: 'Vertex AI',
                blurb: 'Signs the function tools you give to Vertex AI.',
                start: 'pip install "vouch-protocol[vertex]"',
            },
            {
                name: 'n8n',
                blurb: 'Signs each item in an n8n Python Code node.',
                start: 'pip install "vouch-protocol[n8n]"',
            },
            {
                name: 'Streamlit',
                blurb: 'Shows a signed seal and a verification card inside a Streamlit app.',
                start: 'pip install "vouch-protocol[streamlit]"',
            },
        ],
    },
    {
        eyebrow: 'SDKs',
        title: 'The language you already use',
        intro: 'One shared crypto core, so every language produces byte-identical output, checked against shared test vectors.',
        tools: [
            { name: 'Python', blurb: 'The full reference implementation, running on the shared core.', start: 'pip install vouch-protocol' },
            { name: 'TypeScript', blurb: 'For the browser and Node, running on the shared core.', start: 'npm i @vouch-protocol-official/sdk' },
            { name: 'Go', blurb: 'The one signing sidecar, for every language, running on the shared core. Ready-made binaries for Linux, macOS and Windows, or the container image.', start: 'docker run ghcr.io/vouch-protocol/sidecar:latest' },
            { name: 'Rust', blurb: 'The shared core that every wrapper is built on. Its sdk feature (new in 5.0.0) adds AgentIdentity, a guard and rules in code. It also builds for microcontrollers.', start: 'cargo add vouch-core' },
            {
                name: 'Raspberry Pi',
                blurb: 'Ready-made wheels for 64-bit and 32-bit Raspberry Pi OS, so the install needs no compiler. Covers the Pi 2, 3, 4, 5 and Zero 2 W.',
                start: 'pip install vouch-protocol',
                href: '/help/#raspberry-pi',
                hrefLabel: 'Raspberry Pi guide →',
            },
            {
                name: 'Microcontrollers',
                blurb: 'The Rust core without the standard library, for the Raspberry Pi Pico (RP2040) and the ESP32-C3. It verifies credentials and checks grant chains and robot commands, with the time passed in, and gives the same verdicts as the full build.',
                start: 'cargo add vouch-core --no-default-features --features alloc',
                href: '/help/#microcontrollers',
                hrefLabel: 'Microcontroller guide →',
            },
            { name: 'Java and Kotlin', blurb: 'On the JVM, from Maven Central (Java 21 or later). New in 5.0.0: AgentIdentity, a guard with policy rules, guarded MCP calls, audit trails and signed media.', start: 'implementation("io.github.vouch-protocol:vouch-core:5.1.1")' },
            { name: '.NET', blurb: 'For C#. New in 5.0.0: AgentIdentity, a guard with policy rules, guarded MCP calls, audit trails and signed media.', start: 'VouchProtocol.Core', tag: 'Preview' },
            { name: 'Swift', blurb: 'For iOS and macOS. New in 5.0.0: AgentIdentity, a guard with policy rules, guarded MCP calls, audit trails and signed media.', start: 'github.com/vouch-protocol/vouch-swift', tag: 'Preview' },
            { name: 'C, C++ and WebAssembly', blurb: 'For native, embedded, browser, and edge. In C++, vouch::AgentIdentity and vouch::Guard (new in 5.0.0).', tag: 'Preview' },
        ],
    },
    {
        eyebrow: 'Inside your AI tools',
        title: 'Add Vouch Protocol from where you already work',
        intro: 'Packages that teach your AI assistant how to wire Vouch Protocol into your code, running on your own subscription.',
        tools: [
            {
                name: 'Claude Skill',
                blurb: 'Install it as a Claude Code plugin from the Vouch Protocol marketplace, then Claude knows how to add Vouch Protocol to your repo. It loads automatically when you mention Vouch Protocol.',
                start: '/plugin marketplace add vouch-protocol/vouch\n/plugin install vouch-protocol@vouch',
                href: '/help/#claude-skill-install',
                hrefLabel: 'Install guide →',
            },
            {
                name: 'OpenAI Custom GPT',
                blurb: 'The same knowledge inside ChatGPT. Build your own GPT from openai-gpt/ in the GPT builder, then ask it to wire Vouch Protocol into your code.',
                href: '/help/#openai-gpt-build',
                hrefLabel: 'Build guide →',
                secondary: { label: 'Want a ready-made GPT? Ask for one', href: ASK_FOR_GPT_URL },
            },
            {
                name: 'Gemini Gem',
                blurb: 'The same knowledge inside Gemini. Open the shared Gem and ask it to wire Vouch Protocol into your code.',
                href: SHARED_GEM_URL,
                hrefLabel: 'Open the Gem →',
                external: true,
            },
            {
                name: 'VS Code extension',
                blurb: 'Sign and verify from inside the editor, scaffold an agent identity, and open the Vouch Protocol AI Assistant without leaving VS Code.',
                href: 'https://github.com/vouch-protocol/vouch/tree/main/vscode-vouch',
                hrefLabel: 'On GitHub →',
            },
        ],
    },
    {
        eyebrow: 'Media and the web',
        title: 'Prove where content came from',
        intro: 'Provenance for images, audio, and the open web.',
        tools: [
            { name: 'C2PA Content Credentials', blurb: 'Sign images so their origin and edits can be verified.' },
            { name: 'Vouch Sonic', blurb: 'An audio watermark that carries provenance through sound itself.' },
            { name: 'Browser extension', blurb: 'Sign and verify content on the page, for Chrome and Edge.' },
            { name: 'Mobile capture app', blurb: 'Capture-time signing on a phone, with device-level attestation from the secure enclave, plus Vouch Sonic.' },
        ],
    },
    {
        eyebrow: 'For your repositories',
        title: 'Guard the code itself',
        intro: 'Catch problems at the pull request, before they merge.',
        tools: [
            {
                name: 'Gatekeeper GitHub App',
                blurb: 'Verifies commit signatures on every pull request and blocks leaked Vouch Protocol keys before they land.',
                href: 'https://github.com/vouch-protocol/vouch/tree/main/github-app',
                hrefLabel: 'On GitHub →',
            },
            {
                name: 'GitHub Action: vouch-scan',
                blurb: 'Fails a build when a Vouch Protocol key is found in the repository. Add one step to your workflow.',
                start: '- uses: vouch-protocol/vouch/actions/vouch-scan@main',
                href: 'https://github.com/vouch-protocol/vouch/tree/main/actions/vouch-scan',
                hrefLabel: 'On GitHub →',
            },
        ],
    },
    {
        eyebrow: 'For the ecosystem',
        title: 'See the whole picture',
        intro: 'An open benchmark of how trustworthy the agent world actually is.',
        tools: [
            {
                name: 'Agent Trust Index',
                blurb: 'Scans agents in the wild and measures how many can actually prove who they are. In the first sweep of 11,680 public agents, just 1.3% could.',
                href: '/agent-trust-index/',
                hrefLabel: 'View the Index →',
            },
        ],
    },
];

function Start({ cmd }: { cmd: string }) {
    // Copyable command. A fixed height makes every card's code block identical, so a
    // row of cards lines up at the top. A long command scrolls horizontally within
    // that height (scrollbar sits at the bottom) instead of growing the box upward.
    // The copy button always carries the full command. Vertical padding is trimmed so
    // the line plus the scrollbar fit inside the fixed height.
    return <CodeBlock code={cmd} className="text-[0.8rem] !py-3 h-[4rem]" />;
}

export default function ToolsPage() {
    return (
        <main className="min-h-screen bg-parchment text-ink">
            <div className="container-wide py-16 md:py-24">
                <header className="mb-12">
                    <p className="eyebrow text-burgundy mb-3">What we have built</p>
                    <h1 className="font-serif text-[2.2rem] md:text-[2.8rem] leading-tight tracking-tight mb-4">
                        Vouch Protocol&trade; is not one tool.<br />
                        It is a whole set of them.
                    </h1>
                    <p className="font-serif italic text-ink-soft text-[1.1rem] max-w-prose leading-relaxed">
                        A command line, a standalone server your agents can call, SDKs in every major
                        language, packages for your AI tools, trust primitives for robots, media
                        provenance, a guard for your repositories, and an open benchmark of the whole
                        agent ecosystem. Everything here is open source and free.
                    </p>
                </header>

                <div className="space-y-16">
                    {GROUPS.map((group) => (
                        <section key={group.eyebrow}>
                            <div className="mb-6 pb-3 border-b border-rule">
                                <p className="eyebrow text-burgundy mb-1">{group.eyebrow}</p>
                                <h2 className="font-serif text-[1.6rem] font-semibold tracking-tight">{group.title}</h2>
                                <p className="text-ink-soft italic mt-1 leading-relaxed">{group.intro}</p>
                            </div>

                            <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-4">
                                {group.tools.map((tool) => (
                                    <article key={tool.name} className="bg-parchment-warm border border-rule p-6 flex flex-col min-w-0">
                                        <div className="flex items-baseline justify-between gap-3">
                                            <h3 className="font-serif text-[1.2rem] font-semibold tracking-tight">{tool.name}</h3>
                                            {tool.tag && (
                                                <span className="font-mono uppercase text-[0.58rem] tracking-[0.16em] border border-ink-faint text-ink-faint px-1.5 py-0.5">
                                                    {tool.tag}
                                                </span>
                                            )}
                                        </div>
                                        <p className="text-ink leading-relaxed mt-2 text-[0.96rem]">{tool.blurb}</p>
                                        {/* mt-auto pins the command (and link) to the bottom of the card
                                            so every card's code block aligns on the same baseline. */}
                                        <div className="mt-auto">
                                            {tool.start && <Start cmd={tool.start} />}
                                            {tool.href && tool.external && (
                                                <a
                                                    href={tool.href}
                                                    target="_blank"
                                                    rel="noopener noreferrer"
                                                    className="font-mono uppercase text-[0.65rem] tracking-[0.14em] text-ink border-b border-ink no-underline hover:text-burgundy hover:border-burgundy w-fit mt-3 transition-colors block"
                                                >
                                                    {tool.hrefLabel || 'Learn more →'}
                                                </a>
                                            )}
                                            {tool.href && !tool.external && (
                                                <Link
                                                    href={tool.href}
                                                    className="font-mono uppercase text-[0.65rem] tracking-[0.14em] text-ink border-b border-ink no-underline hover:text-burgundy hover:border-burgundy w-fit mt-3 transition-colors block"
                                                >
                                                    {tool.hrefLabel || 'Learn more →'}
                                                </Link>
                                            )}
                                            {tool.secondary && (
                                                <a
                                                    href={tool.secondary.href}
                                                    target="_blank"
                                                    rel="noopener noreferrer"
                                                    className="block mt-3 text-[0.85rem] text-ink-soft underline decoration-1 underline-offset-2 hover:text-burgundy"
                                                >
                                                    {tool.secondary.label}
                                                </a>
                                            )}
                                        </div>
                                    </article>
                                ))}
                            </div>
                        </section>
                    ))}
                </div>

                <footer className="mt-16 border-t border-rule pt-8 flex flex-col md:flex-row gap-4 md:justify-between text-[0.92rem]">
                    <Link
                        href="/onboard/"
                        className="font-mono uppercase tracking-[0.14em] text-[0.7rem] text-ink border-b border-ink no-underline hover:bg-ink hover:text-parchment px-1 py-0.5 transition-colors w-fit"
                    >
                        Get started →
                    </Link>
                    <Link
                        href="https://github.com/vouch-protocol/vouch"
                        className="font-mono uppercase tracking-[0.14em] text-[0.7rem] text-ink-soft border-b border-rule no-underline hover:text-ink px-1 py-0.5 transition-colors w-fit"
                    >
                        Source on GitHub →
                    </Link>
                </footer>
            </div>
        </main>
    );
}
