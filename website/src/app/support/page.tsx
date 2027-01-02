import type { Metadata } from 'next';
import Link from 'next/link';
import { SHARED_GEM_URL } from '@/lib/shared-gem';

export const metadata: Metadata = {
  title: 'Support',
  description:
    'How to get help with Vouch Protocol: the Vouch Protocol AI Assistant chat, the FAQ and guides for self-serve answers, GitHub Issues for bugs, Discord for community discussion, and the public-credentials mailing list for specification questions.',
};

type Channel = {
  eyebrow: string;
  title: string;
  body: string;
  cta: { label: string; href: string };
  secondary?: { label: string; href: string };
};

// Tell us: one direct link for each thing a visitor may want to send.
const TELL_US: Channel[] = [
  {
    eyebrow: 'Something is broken',
    title: 'Report a bug',
    body: 'Tell us what you did, what you expected and what happened instead.',
    cta: { label: 'Report a bug', href: 'https://github.com/vouch-protocol/vouch/issues/new?template=bug_report.yml' },
  },
  {
    eyebrow: 'Something is missing',
    title: 'Request a feature',
    body: 'Describe what you want to do and cannot do yet.',
    cta: { label: 'Request a feature', href: 'https://github.com/vouch-protocol/vouch/issues/new?template=feature_request.yml' },
  },
  {
    eyebrow: 'Something on your mind',
    title: 'Share feedback',
    body: 'Say what works well for you and what feels hard.',
    cta: { label: 'Share feedback', href: 'https://github.com/vouch-protocol/vouch/discussions/new?category=general' },
  },
  {
    eyebrow: 'Something is unclear',
    title: 'Ask a question',
    body: 'Ask anything about using Vouch Protocol, and others can find the answer later.',
    cta: { label: 'Ask a question', href: 'https://github.com/vouch-protocol/vouch/discussions/new?category=q-a' },
  },
];

// Start here: the three self-serve surfaces, AI assistant first.
const PRIMARY: Channel[] = [
  {
    eyebrow: 'For quick answers',
    title: 'Vouch Protocol AI Assistant',
    body: 'A retrieval-grounded AI assistant that knows the specification, the SDKs, the conformance levels, and the compliance mappings. Every reply is itself signed by a real Vouch Protocol credential. Use the web chat for the fastest path, or email if you prefer.',
    cta: { label: 'Open the chat', href: '/ask/' },
    secondary: { label: 'ask@vouch-protocol.com', href: 'mailto:ask@vouch-protocol.com' },
  },
  {
    eyebrow: 'For common questions',
    title: 'FAQ',
    body: 'Plain-English answers to the questions we hear most, grouped by audience: developers, robots and embodied agents, businesses, and the simply curious.',
    cta: { label: 'Read the FAQ', href: '/faq/' },
  },
  {
    eyebrow: 'For step-by-step help',
    title: 'Help & Guides',
    body: 'Long-form guides for quickstarts, deployment, cross-language verification, robotics, and integrations, each with runnable code.',
    cta: { label: 'Open the guides', href: '/help/' },
  },
  {
    eyebrow: 'For seeing it work',
    title: 'Interactive demos',
    body: 'Run the accountable-autonomy controls in your browser: an agent that must state why before it acts, an irreversible action you can veto during a live challenge window, and a delegation chain whose caveats block an out-of-envelope action two hops down.',
    cta: { label: 'Open the demos', href: '/demos/' },
  },
];

// The other channels, in order. The standards mailing list comes last.
const CHANNELS: Channel[] = [
  {
    eyebrow: 'For community discussion',
    title: 'Discord',
    body: 'Real-time discussion, quick questions, and integration help. Channels for general discussion, ideas and feedback, dev-discussion, support, and github-activity.',
    cta: { label: 'Join the Discord', href: 'https://discord.gg/mMqx5cG9Y' },
  },
  {
    eyebrow: 'For specification questions',
    title: 'Standards mailing list',
    body: 'The public-credentials list is the venue for normative questions about the specification, transition pathways to the VC Working Group, and proposed clarifications.',
    cta: { label: 'public-credentials@w3.org', href: 'mailto:public-credentials@w3.org' },
  },
];

const QUICK_LINKS = [
  { label: 'Specification', href: '/specs/', body: 'The full report, a dated copy you can cite, and a short summary.' },
  { label: 'CHANGELOG', href: 'https://github.com/vouch-protocol/vouch/blob/main/CHANGELOG.md', external: true, body: 'Every version, every shipped feature.' },
  { label: 'Test vectors', href: 'https://github.com/vouch-protocol/vouch/tree/main/test-vectors', external: true, body: 'Cross-language vectors to check your implementation against.' },
  { label: 'GitHub repository', href: 'https://github.com/vouch-protocol/vouch', external: true, body: 'Source, SDKs, and reference implementations.' },
];

function ChannelCard({ channel }: { channel: Channel }) {
  // Equal-height flex column: the body grows and the button sits at the bottom,
  // so a row of cards puts every button on the same line. A second link goes
  // above the button as plain text, so it never pushes one card's button down.
  return (
    <div className="border-t-2 border-ink pt-5 flex flex-col h-full">
      <div className="eyebrow mb-2">{channel.eyebrow}</div>
      <h2 className="font-serif font-semibold text-[1.4rem] tracking-tight mb-3">{channel.title}</h2>
      <p className="text-ink-soft leading-relaxed mb-5">{channel.body}</p>
      <div className="mt-auto">
        {channel.secondary && (
          <p className="mb-3 text-[0.9rem] text-ink-soft">
            or{' '}
            <a
              href={channel.secondary.href}
              target={channel.secondary.href.startsWith('http') ? '_blank' : undefined}
              rel={channel.secondary.href.startsWith('http') ? 'noopener noreferrer' : undefined}
              className="text-burgundy underline decoration-1 underline-offset-2 hover:text-burgundy-dark break-all"
            >
              {channel.secondary.label}
            </a>
          </p>
        )}
        <a
          href={channel.cta.href}
          target={channel.cta.href.startsWith('http') ? '_blank' : undefined}
          rel={channel.cta.href.startsWith('http') ? 'noopener noreferrer' : undefined}
          className={`btn-primary max-w-full ${channel.cta.label.includes('@') ? 'break-all' : ''}`}
        >
          {channel.cta.label}
        </a>
      </div>
    </div>
  );
}

export default function SupportPage() {
  return (
    <>
      {/* Hero */}
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Support</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            How to get help.
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            Start with the Vouch Protocol AI Assistant, the FAQ, or the guides. They answer most questions in seconds.
            For everything else there is the issue tracker, Discord, and the specification mailing list.
          </p>
        </div>
      </section>

      {/* Start here */}
      <section className="border-b border-rule">
        <div className="container-wide py-16">
          <div className="section-heading mb-8">
            <span className="num">§ I</span>
            <h2>Start here</h2>
          </div>
          <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-10">
            {PRIMARY.map((channel) => (
              <ChannelCard key={channel.title} channel={channel} />
            ))}
          </div>
        </div>
      </section>

      {/* Tell us: bug, feature, feedback, question */}
      <section id="tell-us" className="border-b border-rule scroll-mt-20">
        <div className="container-wide py-16">
          <div className="section-heading mb-8">
            <span className="num">§ II</span>
            <h2>Tell us</h2>
          </div>
          <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-10">
            {TELL_US.map((channel) => (
              <ChannelCard key={channel.title} channel={channel} />
            ))}
          </div>
          <p className="mt-8 text-ink-soft text-[0.95rem] leading-relaxed max-w-prose">
            These open on GitHub, so you need a free GitHub account. Found a security problem? Never put it in a
            public issue or discussion.{' '}
            <a
              href="https://github.com/vouch-protocol/vouch/security/advisories/new"
              target="_blank"
              rel="noopener noreferrer"
              className="underline decoration-1 underline-offset-2 hover:text-burgundy"
            >
              Report it privately
            </a>
            .
          </p>
        </div>
      </section>

      {/* Concepts explained: the in-depth "why" pages, featured above the channels */}
      <section className="border-b border-rule">
        <div className="container-wide py-12">
          <Link
            href="/concepts/"
            className="group block border border-rule border-l-4 border-l-burgundy bg-parchment-warm px-6 py-7 md:px-8 no-underline hover:border-burgundy transition-colors"
          >
            <div className="eyebrow mb-2">For understanding how it works</div>
            <div className="flex items-baseline justify-between gap-4">
              <h2 className="font-serif font-semibold text-ink text-[1.6rem] tracking-tight">Concepts explained</h2>
              <span aria-hidden="true" className="text-burgundy text-[1.3rem] transition-transform group-hover:translate-x-1">
                &rarr;
              </span>
            </div>
            <p className="text-ink-soft leading-relaxed mt-3 max-w-prose">
              Why does a verifier have to trust a DID when the signature already checks out? What does a
              passphrase protect? Why do some credentials carry two signatures? Twelve core ideas, one page
              each, explained step by step in plain words, with the attack each one stops.
            </p>
          </Link>
        </div>
      </section>

      {/* Other channels */}
      <section className="border-b border-rule">
        <div className="container-wide py-16">
          <div className="section-heading mb-8">
            <span className="num">§ III</span>
            <h2>Other channels</h2>
          </div>
          <div className="grid md:grid-cols-2 gap-10">
            {CHANNELS.map((channel) => (
              <ChannelCard key={channel.title} channel={channel} />
            ))}
          </div>
          {/* Security disclosure: a slim callout, not a channel of its own. */}
          <div className="mt-10 border-l-2 border-burgundy bg-burgundy/[0.03] px-5 py-4">
            <p className="text-ink-soft text-[0.95rem] leading-relaxed">
              <strong className="text-ink">Security disclosure.</strong> Please do not file a public GitHub
              issue for a vulnerability. Follow the coordinated process and PGP key in{' '}
              <a
                href="https://github.com/vouch-protocol/vouch/blob/main/SECURITY.md"
                target="_blank"
                rel="noopener noreferrer"
                className="underline decoration-1 underline-offset-2 hover:text-burgundy"
              >
                SECURITY.md
              </a>
              . The editor acknowledges within 48 hours and coordinates a disclosure timeline.
            </p>
          </div>
        </div>
      </section>

      {/* AI-tool packages: same answers inside the visitor's own AI assistant */}
      <section className="border-b border-rule">
        <div className="container-wide py-16">
          <div className="section-heading mb-6">
            <span className="num">§ IV</span>
            <h2>Run it within your own favourite AI assistant</h2>
          </div>
          <p className="text-ink-soft leading-relaxed max-w-prose mb-6">
            The same canonical Vouch knowledge that powers{' '}
            <Link href="/ask/" className="underline decoration-1 underline-offset-2 hover:text-burgundy">
              the web chat
            </Link>{' '}
            is also packaged for three other AI tools, so you can ask Vouch questions inside the
            AI assistant you already use. These run on{' '}<em>your</em>{' '}plan, not ours.
          </p>
          <div className="grid md:grid-cols-3 gap-6 max-w-prose-wide">
            <a
              href="https://github.com/vouch-protocol/vouch/tree/main/claude-skill"
              target="_blank"
              rel="noopener noreferrer"
              className="block border border-rule p-5 hover:border-burgundy transition-colors no-underline"
            >
              <h3 className="font-serif font-semibold text-[1.1rem] mb-2">Claude Skill</h3>
              <p className="text-ink-soft text-[0.9rem] leading-relaxed">
                Drop the <code className="font-mono text-[0.85em]">claude-skill/</code> folder into{' '}
                <code className="font-mono text-[0.85em]">~/.claude/skills/</code>. Claude Code picks it up automatically.
              </p>
            </a>
            <a
              href="https://github.com/vouch-protocol/vouch/tree/main/openai-gpt"
              target="_blank"
              rel="noopener noreferrer"
              className="block border border-rule p-5 hover:border-burgundy transition-colors no-underline"
            >
              <h3 className="font-serif font-semibold text-[1.1rem] mb-2">OpenAI Custom GPT</h3>
              <p className="text-ink-soft text-[0.9rem] leading-relaxed">
                Paste the configuration from{' '}
                <code className="font-mono text-[0.85em]">openai-gpt/</code> into ChatGPT&apos;s GPT builder.
              </p>
            </a>
            <div className="border border-rule p-5 hover:border-burgundy transition-colors">
              <h3 className="font-serif font-semibold text-[1.1rem] mb-2">Gemini Gem</h3>
              <p className="text-[0.9rem] leading-relaxed mb-2">
                <a
                  href={SHARED_GEM_URL}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="underline decoration-1 underline-offset-2 hover:text-burgundy"
                >
                  Open the Vouch Protocol Helper in Gemini
                </a>
              </p>
              <p className="text-ink-soft text-[0.9rem] leading-relaxed">
                Or build your own from{' '}
                <a
                  href="https://github.com/vouch-protocol/vouch/tree/main/gemini-gem"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="underline decoration-1 underline-offset-2 hover:text-burgundy"
                >
                  <code className="font-mono text-[0.85em]">gemini-gem/</code>
                </a>
                .
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* Before opening an issue */}
      <section className="border-b border-rule">
        <div className="container-wide py-16">
          <div className="section-heading">
            <span className="num">§ V</span>
            <h2>Before opening an issue</h2>
          </div>
          <p className="text-ink-soft leading-relaxed max-w-prose mb-6">
            A quick checklist that resolves most of the questions we see:
          </p>
          <ol className="list-decimal list-outside ml-6 space-y-3 text-ink-soft max-w-prose-wide">
            <li>
              <strong>Check the CHANGELOG.</strong> The feature may already have shipped (or been deprecated) in a version
              you do not have. Current release is 5.1.1. The last number of a version is bug fixes only, the middle number brings something new
              and can tighten a security check on purpose, and the first number changes how you sign or verify. See{' '}
              <Link href="/help/#versions-and-upgrades" className="underline decoration-1 underline-offset-2 hover:text-burgundy">Versions and upgrades</Link>.
            </li>
            <li>
              <strong>Search the FAQ.</strong> Most cross-language verification mismatches, install failures, and verifier
              rejections have a known cause.
            </li>
            <li>
              <strong>Search closed GitHub issues.</strong> If somebody hit it before, the resolution is usually in the
              issue thread or referenced commit.
            </li>
            <li>
              <strong>Reproduce against the published test vectors.</strong> If a Python-generated test vector verifies in
              your TypeScript or Go code, the bug is probably in your integration; if not, it is probably in the SDK.
            </li>
            <li>
              <strong>Include the version, OS, and the minimal reproducer.</strong> "It fails for me" is not actionable; a
              10-line script that fails is.
            </li>
          </ol>
        </div>
      </section>

      {/* Quick links */}
      <section>
        <div className="container-wide py-16">
          <div className="section-heading">
            <span className="num">§ VI</span>
            <h2>Quick links</h2>
          </div>
          <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-6">
            {QUICK_LINKS.map((link) => (
              <a
                key={link.label}
                href={link.href}
                target={link.external ? '_blank' : undefined}
                rel={link.external ? 'noopener noreferrer' : undefined}
                className="block border border-rule p-5 hover:border-burgundy transition-colors no-underline"
              >
                <h3 className="font-serif font-semibold text-[1.1rem] mb-2">{link.label}</h3>
                <p className="text-ink-soft text-[0.9rem] leading-relaxed">{link.body}</p>
              </a>
            ))}
          </div>
        </div>
      </section>
    </>
  );
}
