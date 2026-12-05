import type { Metadata } from 'next';
import Link from 'next/link';
import { FAQ_SECTIONS } from './faq-data';
import FAQClient from './FAQClient';

export const metadata: Metadata = {
  title: 'FAQ',
  description:
    'Short answers about Vouch Protocol: what it is, how to start, how it keeps you safe, AI agents, robots, post-quantum signatures, running it in production, and fixing common problems.',
};

export default function FAQPage() {
  const totalQuestions = FAQ_SECTIONS.reduce((sum, s) => sum + s.items.length, 0);

  return (
    <>
      {/* Hero */}
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Frequently Asked Questions</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            Short answers to the questions people ask first.
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            {totalQuestions} questions in {FAQ_SECTIONS.length} groups, in the order most people ask them: what it is,
            how to start, how it keeps you safe, then agents, robots and running it. Each answer links to the
            Help guide that goes deeper. The list on the left jumps between groups, and the search box looks
            through every answer. For every policy key, command-line flag, sidecar route and refusal reason,
            see the{' '}
            <Link href="/reference/" className="text-burgundy underline-offset-4 hover:underline">
              developer reference
            </Link>
            .
          </p>
        </div>
      </section>

      {/* FAQ content */}
      <section>
        <div className="container-wide py-12 md:py-16">
          <FAQClient sections={FAQ_SECTIONS} />
        </div>
      </section>
    </>
  );
}
