import Link from 'next/link';
import type { Metadata } from 'next';
import CodeBlock from '@/components/CodeBlock';
import { highlight } from '@/components/highlight';

export const metadata: Metadata = {
    title: 'Conformance Levels',
    description:
        'Three deployment tiers for Vouch Protocol: L1 (credential), L2 (sidecar + delegation + revocation), L3 (state verifiable + post-quantum).',
};

type Level = {
    id: 'L1' | 'L2' | 'L3';
    name: string;
    tagline: string;
    targetUser: string;
    must: string[];
    omits: string[];
    accent: string;
};

const LEVELS: Level[] = [
    {
        id: 'L1',
        name: 'Credential',
        tagline: 'Ad hoc agent-action attestation.',
        targetUser:
            'Single agents signing occasional actions. No long-running runtime. No structural capability bounds required.',
        must: [
            'Issue and verify Vouch Credentials',
            'Sign with the eddsa-jcs-2022 cryptosuite (Ed25519 over RFC 8785 JCS)',
            'Resolve issuer DIDs (did:web, did:key at minimum)',
            'Never report a credential valid without checking its proof',
            'Enforce credential validity windows',
            'Accept each credential only once (replay protection on by default)',
            'Report a credential presented twice with the code nonce_replay',
        ],
        omits: ['Delegation chains', 'Sidecar pattern', 'Status-list revocation', 'State Verifiability'],
        accent: 'parchment-warm',
    },
    {
        id: 'L2',
        name: 'Structural-Security',
        tagline: 'Sidecar + delegation + revocation.',
        targetUser:
            'Production deployments with LLM-driven agents. Capability bounds and revocation are required.',
        must: [
            'Everything from L1',
            'Identity Sidecar pattern: signing key isolated from the LLM, rules from the policy file enforced before signing',
            'Delegation chains that narrow on every dimension and start at a trusted root, with no fixed depth limit',
            'BitstringStatusList status, checked by default and refused when it cannot be checked',
            'One fixed code for each common reason to refuse a delegation chain',
            'A stated reason for each signing request the sidecar refuses',
        ],
        omits: ['Dual-proof post-quantum profile', 'Heartbeat Protocol', 'Vitals service quorum'],
        accent: 'parchment-deep',
    },
    {
        id: 'L3',
        name: 'State Verifiable + PQ',
        tagline: 'The full protocol.',
        targetUser:
            'Long-running agents in regulated or adversarial environments. High-stakes actions (financial transfers, regulated submissions, clinical records, production deployments).',
        must: [
            'Everything from L2',
            'Post-quantum proof set (eddsa-jcs-2022 + mldsa44-jcs-2024)',
            'Heartbeat Protocol with configurable renewal interval',
            'Trust entropy decay against per-action thresholds',
            'Behavioural attestation digests + canary commit/reveal chains',
            'M-of-N vitals service quorum, with role-specialised vitals services (policy, behaviour, budget)',
        ],
        omits: [],
        accent: 'parchment',
    },
];

export default function ConformancePage() {
    return (
        <main className="min-h-screen bg-parchment text-ink">
            <div className="container-wide py-16 md:py-24">
                <header className="mb-12">
                    <p className="eyebrow text-burgundy mb-3">Specification §17</p>
                    <h1 className="font-serif text-[2.2rem] md:text-[2.8rem] leading-tight tracking-tight mb-4">
                        Three deployment tiers,<br />one protocol
                    </h1>
                    <p className="font-serif italic text-ink-soft text-[1.1rem] max-w-prose leading-relaxed">
                        Vouch Protocol&trade; conforms at one of three levels. Higher levels are
                        strict supersets of lower levels. Deployments declare the level they target;
                        verifiers expect at least that level&apos;s guarantees.
                    </p>
                </header>

                <section className="space-y-12">
                    {LEVELS.map((lvl) => (
                        <article key={lvl.id} className={`bg-${lvl.accent} border border-rule p-8 md:p-10`}>
                            <header className="flex items-baseline gap-4 mb-3 border-b border-rule-light pb-4">
                                <span className="font-mono uppercase tracking-[0.18em] text-burgundy text-[0.75rem]">
                                    Level {lvl.id.slice(1)}
                                </span>
                                <h2 className="font-serif text-[1.5rem] md:text-[1.7rem] font-semibold tracking-tight">
                                    {lvl.name}
                                </h2>
                            </header>
                            <p className="font-serif italic text-ink-soft text-[1.05rem] mb-6">{lvl.tagline}</p>

                            <h3 className="eyebrow mb-2">Target deployment</h3>
                            <p className="mb-6 text-ink leading-relaxed">{lvl.targetUser}</p>

                            <h3 className="eyebrow mb-2">A conforming {lvl.id} implementation MUST</h3>
                            <ul className="list-disc list-outside pl-5 space-y-1.5 mb-6 marker:text-burgundy">
                                {lvl.must.map((m) => (
                                    <li key={m} className="text-ink leading-relaxed">{m}</li>
                                ))}
                            </ul>

                            {lvl.omits.length > 0 && (
                                <>
                                    <h3 className="eyebrow mb-2">MAY omit</h3>
                                    <ul className="list-disc list-outside pl-5 space-y-1 marker:text-ink-faint">
                                        {lvl.omits.map((o) => (
                                            <li key={o} className="text-ink-faint italic leading-relaxed">{o}</li>
                                        ))}
                                    </ul>
                                </>
                            )}
                        </article>
                    ))}
                </section>

                <section className="mt-16 border-t border-rule pt-12">
                    <h2 className="font-serif text-[1.5rem] font-semibold mb-4">Which tier is right for me?</h2>
                    <div className="space-y-4 text-ink leading-relaxed max-w-prose">
                        <p>
                            <strong className="font-semibold">Just signing a few actions, no LLM runtime?</strong> L1 is enough.
                            You get a verifiable credential per action.
                        </p>
                        <p>
                            <strong className="font-semibold">Running an LLM agent in production?</strong> L2. The Sidecar pattern
                            is the security primitive that bounds a prompt-injected LLM. Without it, a compromised LLM context
                            can sign arbitrary intents.
                        </p>
                        <p>
                            <strong className="font-semibold">Regulated industry, long-running agents, or post-quantum mandate?</strong> L3.
                            The Heartbeat layer makes silent compromise observable. The dual-proof PQ profile is the migration
                            path off Ed25519 without breaking existing verifiers.
                        </p>
                    </div>
                </section>

                <section className="mt-12">
                    <h2 className="font-serif text-[1.5rem] font-semibold mb-3">Conformance declaration</h2>
                    <p className="text-ink leading-relaxed mb-4">
                        Deployments SHOULD publish a machine-readable conformance declaration at a stable URL:
                    </p>
                    <pre className="font-mono text-[0.82rem] leading-relaxed">{highlight(`{
  "@context": ["https://vouch-protocol.com/contexts/conformance/v1"],
  "type": "VouchConformanceDeclaration",
  "deployment": "did:web:example.com",
  "level": "L2",
  "implementations": ["vouch-protocol==4.4.0", "vouch-sidecar"],
  "validated": "2026-12-04T00:00:00Z",
  "testVectorsPassing": ["jcs", "eddsa-jcs-2022", "bitstring-status-list",
                         "delegation-chain", "proof-set", "http-resource"]
}`, 'json')}</pre>
                </section>

                <section className="mt-12 border-t border-rule pt-12">
                    <p className="eyebrow text-burgundy mb-2">Machine-verified</p>
                    <h2 className="font-serif text-[1.5rem] font-semibold mb-3">Conformance you can run yourself</h2>
                    <p className="text-ink leading-relaxed max-w-prose mb-4">
                        A conformance level rests on machine-checked evidence. A shared, language-neutral
                        set of test vectors pins the exact bytes a conforming implementation must produce,
                        for JCS canonicalization, the eddsa-jcs-2022 proof, BitstringStatusList revocation,
                        the post-quantum proof set, audit trails, and robotics. Every SDK runs the same
                        vectors in CI, so a credential signed in one language verifies byte-for-byte in every
                        other. The <code>testVectorsPassing</code> field in the declaration above names which
                        sets an implementation has cleared.
                    </p>
                    <p className="text-ink leading-relaxed max-w-prose mb-4">
                        The Python package carries a self-test that checks the SDK against L1 to L3 and prints the
                        highest level it fully passes. It runs anywhere after an install:
                    </p>
                    <pre className="bg-ink text-parchment font-mono text-[0.78rem] leading-relaxed p-5 overflow-x-auto max-w-3xl mb-6">{highlight(`pip install vouch-protocol
python -m vouch.tools.conformance`, 'bash')}</pre>
                    <div className="flex flex-wrap gap-4">
                        <Link
                            href="https://github.com/vouch-protocol/vouch/tree/main/test-vectors"
                            className="font-mono uppercase tracking-[0.14em] text-[0.7rem] text-ink border-b border-ink no-underline hover:bg-ink hover:text-parchment px-1 py-0.5 transition-colors w-fit"
                        >
                            The test vectors &rarr;
                        </Link>
                        <Link
                            href="https://github.com/vouch-protocol/vouch/tree/main/tests"
                            className="font-mono uppercase tracking-[0.14em] text-[0.7rem] text-ink-soft border-b border-rule no-underline hover:text-ink px-1 py-0.5 transition-colors w-fit"
                        >
                            The interop tests &rarr;
                        </Link>
                    </div>
                </section>

                <section className="mt-12 border-t border-rule pt-12">
                    <p className="eyebrow text-burgundy mb-2">Show the world</p>
                    <h2 className="font-serif text-[1.5rem] font-semibold mb-3">Wear your conformance level</h2>
                    <p className="text-ink leading-relaxed max-w-prose mb-6">
                        Once a deployment meets a level, advertise it. Put the matching badge in your README
                        and link it back here. Claim the level you actually meet and publish the declaration
                        above: the badge is the claim, the declaration is the proof.
                    </p>
                    <p className="text-ink-soft text-[0.92rem] mb-4">Each level has its own badge. Copy the one you meet:</p>
                    <div className="grid md:grid-cols-3 gap-6 mb-8">
                        <div>
                            {/* eslint-disable-next-line @next/next/no-img-element */}
                            <img src="https://img.shields.io/badge/Vouch_Protocol-L1_Conformant-9B4051?style=flat&labelColor=333" alt="Vouch Protocol L1 Conformant badge" className="h-5 w-auto mb-2" />
                            <CodeBlock
                                code={'[![Vouch Protocol L1 Conformant](https://img.shields.io/badge/Vouch_Protocol-L1_Conformant-9B4051?style=flat&labelColor=333)](https://vouch-protocol.org/conformance/)'}
                                className="text-[0.78rem]"
                            />
                        </div>
                        <div>
                            {/* eslint-disable-next-line @next/next/no-img-element */}
                            <img src="https://img.shields.io/badge/Vouch_Protocol-L2_Conformant-7C2D3A?style=flat&labelColor=333" alt="Vouch Protocol L2 Conformant badge" className="h-5 w-auto mb-2" />
                            <CodeBlock
                                code={'[![Vouch Protocol L2 Conformant](https://img.shields.io/badge/Vouch_Protocol-L2_Conformant-7C2D3A?style=flat&labelColor=333)](https://vouch-protocol.org/conformance/)'}
                                className="text-[0.78rem]"
                            />
                        </div>
                        <div>
                            {/* eslint-disable-next-line @next/next/no-img-element */}
                            <img src="https://img.shields.io/badge/Vouch_Protocol-L3_Conformant-5C1F2C?style=flat&labelColor=333" alt="Vouch Protocol L3 Conformant badge" className="h-5 w-auto mb-2" />
                            <CodeBlock
                                code={'[![Vouch Protocol L3 Conformant](https://img.shields.io/badge/Vouch_Protocol-L3_Conformant-5C1F2C?style=flat&labelColor=333)](https://vouch-protocol.org/conformance/)'}
                                className="text-[0.78rem]"
                            />
                        </div>
                    </div>
                    <Link
                        href="/agent-trust-index/#grade"
                        className="font-mono uppercase tracking-[0.14em] text-[0.7rem] text-ink border-b border-ink no-underline hover:bg-ink hover:text-parchment px-1 py-0.5 transition-colors w-fit inline-block"
                    >
                        Grade your agent&apos;s identity too &rarr;
                    </Link>
                </section>

                <section className="mt-12 border-t border-rule pt-12">
                    <p className="eyebrow text-burgundy mb-2">Coming soon</p>
                    <h2 className="font-serif text-[1.5rem] font-semibold mb-3">What a verified pass earns you</h2>
                    <p className="text-ink leading-relaxed max-w-prose mb-6">
                        Automated conformance testing is on the way. When it lands, a passing run earns a
                        Vouch-verified badge: a signed credential, unique to your implementation, hosted by
                        Vouch and re-checkable by anyone. The badge is the proof, no self-declaration needed.
                    </p>
                    <div className="bg-parchment-warm border border-rule p-6 md:p-8 max-w-3xl">
                        <svg
                            role="img"
                            aria-label="Vouch Verified, L2 Conformant badge"
                            viewBox="0 0 252 22"
                            xmlns="http://www.w3.org/2000/svg"
                            className="block h-7 w-auto"
                        >
                            <clipPath id="cf-clip">
                                <rect width="252" height="22" rx="3" fill="#fff" />
                            </clipPath>
                            <linearGradient id="cf-gloss" x2="0" y2="100%">
                                <stop offset="0" stopColor="#fff" stopOpacity=".12" />
                                <stop offset="1" stopOpacity=".12" />
                            </linearGradient>
                            <g clipPath="url(#cf-clip)">
                                <rect width="132" height="22" fill="#333333" />
                                <rect x="132" width="120" height="22" fill="#7C2D3A" />
                                <rect width="252" height="22" fill="url(#cf-gloss)" />
                            </g>
                            <path
                                d="M9 11 l2.7 2.7 L17.8 7.4"
                                fill="none"
                                stroke="#34D399"
                                strokeWidth="2.2"
                                strokeLinecap="round"
                                strokeLinejoin="round"
                            />
                            <g fontFamily="Verdana,DejaVu Sans,sans-serif" fontSize="11.5">
                                <text x="79" y="16" fill="#010101" fillOpacity="0.3" textAnchor="middle">Vouch Verified</text>
                                <text x="79" y="15" fill="#ffffff" textAnchor="middle">Vouch Verified</text>
                                <text x="192" y="16" fill="#010101" fillOpacity="0.3" textAnchor="middle">L2 Conformant</text>
                                <text x="192" y="15" fill="#ffffff" textAnchor="middle">L2 Conformant</text>
                            </g>
                        </svg>
                        <p className="font-mono text-[0.78rem] text-ink-faint mt-4 break-all">
                            grade.vouch-protocol.com/conformance/<span className="text-ink-soft">a3f9c1&hellip;</span>/badge.svg
                        </p>
                        <p className="text-ink-soft text-[0.9rem] leading-relaxed mt-2">
                            Backed by a signed VouchConformanceCredential. Anyone can fetch it, re-verify the
                            signature, and re-run the test.
                        </p>
                    </div>
                    <p className="text-ink-soft leading-relaxed max-w-prose mt-6">
                        The plan: a one-click GitHub App sets up the test in your own CI, so the result is
                        bound to your exact repo and commit. You get your level, the badge arrives as a pull
                        request you can merge or skip, and the report tells you precisely what to fix to reach
                        the next level.
                    </p>
                </section>

                <section className="mt-12 border-t border-rule pt-12">
                    <p className="eyebrow text-burgundy mb-2">Coming soon</p>
                    <h2 className="font-serif text-[1.5rem] font-semibold mb-3">Test your implementation</h2>
                    <p className="text-ink leading-relaxed max-w-prose mb-6">
                        Run the conformance test in your own CI with a GitHub Action. It asks Vouch for a fresh
                        set of challenges, answers them with your implementation, and submits the transcript.
                        Vouch Protocol re-checks every response server-side, so the result is real, with no
                        self-declaration. A conformance credential proves that the named implementation answered
                        every challenge correctly in that session. The repository and commit it names are as the
                        client reported them; the service does not check them independently.
                    </p>
                    <pre className="bg-ink text-parchment font-mono text-[0.78rem] leading-relaxed p-5 overflow-x-auto max-w-3xl">{highlight(`# .github/workflows/conformance.yml
jobs:
  conformance:
    runs-on: ubuntu-latest
    steps:
      - uses: vouch-protocol/vouch/conformance-action@main
        id: vouch
      - run: echo "Level \${{ steps.vouch.outputs.level }} - \${{ steps.vouch.outputs.badge_url }}"`, 'yaml')}</pre>
                    <div className="grid md:grid-cols-3 gap-6 mt-8 max-w-3xl">
                        <div>
                            <p className="eyebrow-faint mb-2">i.</p>
                            <p className="text-ink-soft text-[0.95rem] leading-relaxed">Add the Action to your CI. It installs your implementation and requests a fresh challenge set.</p>
                        </div>
                        <div>
                            <p className="eyebrow-faint mb-2">ii.</p>
                            <p className="text-ink-soft text-[0.95rem] leading-relaxed">Your implementation answers the challenges. Vouch re-checks each one with the canonical core, so a pass cannot be faked.</p>
                        </div>
                        <div>
                            <p className="eyebrow-faint mb-2">iii.</p>
                            <p className="text-ink-soft text-[0.95rem] leading-relaxed">You get your level, L1 to L3, and a signed, re-checkable badge, exposed as Action outputs.</p>
                        </div>
                    </div>
                </section>

                <section className="mt-12 border-t border-rule pt-12">
                    <p className="eyebrow text-burgundy mb-2">Also coming</p>
                    <h2 className="font-serif text-[1.5rem] font-semibold mb-3">Robotics Conformant, a profile of its own</h2>
                    <p className="text-ink leading-relaxed max-w-prose mb-6">
                        Robots and embodied agents raise questions a software agent does not: hardware-rooted
                        identity, model and config provenance, cryptographically scoped physical limits, a
                        robot-to-robot handshake, an encrypted black box, and a verifiable kill switch. These
                        sit in a separate Robotics Conformant profile rather than on the L1 to L3 ladder,
                        because passing them proves something different from credential conformance.
                    </p>
                    <div className="bg-parchment-warm border border-rule p-6 md:p-8 max-w-xl">
                        <svg
                            role="img"
                            aria-label="Vouch Verified, Robotics Conformant badge"
                            viewBox="0 0 300 22"
                            xmlns="http://www.w3.org/2000/svg"
                            className="block h-7 w-auto"
                        >
                            <clipPath id="rb-clip">
                                <rect width="300" height="22" rx="3" fill="#fff" />
                            </clipPath>
                            <linearGradient id="rb-gloss" x2="0" y2="100%">
                                <stop offset="0" stopColor="#fff" stopOpacity=".12" />
                                <stop offset="1" stopOpacity=".12" />
                            </linearGradient>
                            <linearGradient id="rb-grad" x1="0" y1="0" x2="1" y2="0">
                                <stop offset="0" stopColor="#7C2D3A" />
                                <stop offset="1" stopColor="#FF6B5C" />
                            </linearGradient>
                            <g clipPath="url(#rb-clip)">
                                <rect width="132" height="22" fill="#333333" />
                                <rect x="132" width="168" height="22" fill="url(#rb-grad)" />
                                <rect width="300" height="22" fill="url(#rb-gloss)" />
                            </g>
                            <path
                                d="M9 11 l2.7 2.7 L17.8 7.4"
                                fill="none"
                                stroke="#34D399"
                                strokeWidth="2.2"
                                strokeLinecap="round"
                                strokeLinejoin="round"
                            />
                            <g fontFamily="Verdana,DejaVu Sans,sans-serif" fontSize="11.5">
                                <text x="79" y="16" fill="#010101" fillOpacity="0.3" textAnchor="middle">Vouch Verified</text>
                                <text x="79" y="15" fill="#ffffff" textAnchor="middle">Vouch Verified</text>
                                <text x="216" y="16" fill="#010101" fillOpacity="0.3" textAnchor="middle">Robotics Conformant</text>
                                <text x="216" y="15" fill="#ffffff" textAnchor="middle">Robotics Conformant</text>
                            </g>
                        </svg>
                        <p className="text-ink-soft text-[0.9rem] leading-relaxed mt-4">
                            A distinct badge for robots that pass the robotics profile, issued and re-checkable
                            the same way as the conformance badge.
                        </p>
                    </div>
                    <Link
                        href="/robotics/"
                        className="font-mono uppercase tracking-[0.14em] text-[0.7rem] text-ink border-b border-ink no-underline hover:bg-ink hover:text-parchment px-1 py-0.5 transition-colors w-fit inline-block mt-6"
                    >
                        Explore the robotics profile →
                    </Link>
                </section>

                <footer className="mt-16 border-t border-rule pt-8 flex flex-col md:flex-row gap-4 md:justify-between text-[0.92rem]">
                    <Link
                        href="https://github.com/vouch-protocol/vouch/blob/main/docs/specs/w3c-cg-report.md#17-conformance-levels"
                        className="font-mono uppercase tracking-[0.14em] text-[0.7rem] text-ink border-b border-ink no-underline hover:bg-ink hover:text-parchment px-1 py-0.5 transition-colors w-fit"
                    >
                        Full specification (§17) →
                    </Link>
                    <Link
                        href="/compliance"
                        className="font-mono uppercase tracking-[0.14em] text-[0.7rem] text-ink-soft border-b border-rule no-underline hover:text-ink px-1 py-0.5 transition-colors w-fit"
                    >
                        Regulatory compliance mapping →
                    </Link>
                </footer>
            </div>
        </main>
    );
}
