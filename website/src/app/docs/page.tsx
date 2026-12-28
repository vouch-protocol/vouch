import type { Metadata } from 'next';
import Link from 'next/link';

export const metadata: Metadata = {
  title: 'Docs',
  description:
    'Every Vouch Protocol guide, reference and resource in one place: concepts explained, help and guides, the developer reference, tools, FAQ, onboarding, conformance, compliance, prior art disclosures, the Agent Trust Index, the Vouch Protocol AI Assistant and support.',
};

const CARDS: Array<{ title: string; line: string; href: string }> = [
  { title: 'Concepts explained', line: 'The core ideas, one page each, explained in depth.', href: '/concepts/' },
  { title: 'Help & Guides', line: 'Step-by-step guides with code you can run.', href: '/help/' },
  { title: 'Developer reference', line: 'Every policy key, command, refusal and API.', href: '/reference/' },
  { title: 'Tools', line: 'Everything we have built, with install commands.', href: '/tools/' },
  { title: 'FAQ', line: 'Plain answers to the common questions.', href: '/faq/' },
  { title: 'Onboard wizard', line: 'Step by step, from no identity to a working setup.', href: '/onboard/' },
  { title: 'Conformance', line: 'Three levels an implementation can meet.', href: '/conformance/' },
  { title: 'Compliance mapping', line: 'How it maps to GDPR, the EU AI Act, NIST and HIPAA.', href: '/compliance/' },
  { title: 'Prior Art Disclosures', line: 'Published designs that keep these ideas open.', href: '/disclosures/' },
  { title: 'Agent Trust Index', line: 'How many public agents can prove who they are.', href: '/agent-trust-index/' },
  { title: 'Vouch Protocol AI Assistant', line: 'Ask a question in chat and get an answer.', href: '/ask/' },
  { title: 'Support', line: 'Where to ask, report a bug or talk to people.', href: '/support/' },
];

export default function DocsPage() {
  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Docs</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            Everything, in one place.
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            New here? <Link href="/start/" className="prose-link">Start with a path</Link> that fits you.
          </p>
        </div>
      </section>

      <section>
        <div className="container-wide py-14">
          <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
            {CARDS.map((card) => (
              <Link
                key={card.href}
                href={card.href}
                className="group flex flex-col p-6 border border-rule bg-parchment-warm no-underline hover:border-burgundy transition-colors"
              >
                <span className="flex items-baseline justify-between gap-3">
                  <span className="font-serif font-semibold text-ink text-[1.25rem] tracking-tight">{card.title}</span>
                  <span aria-hidden="true" className="text-burgundy transition-transform group-hover:translate-x-1">
                    &rarr;
                  </span>
                </span>
                <span className="text-ink-soft text-[0.95rem] leading-relaxed mt-2">{card.line}</span>
              </Link>
            ))}
          </div>
        </div>
      </section>
    </>
  );
}
