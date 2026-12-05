import type { Metadata } from 'next';
import Link from 'next/link';
import PathChooser from '@/components/PathChooser';

export const metadata: Metadata = {
  title: 'Start here',
  description:
    'Pick the path that fits you: building AI agents, building robots or devices, owning security or compliance, or just curious about Vouch Protocol.',
};

export default function StartPage() {
  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Start here</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            What brings you here?
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose mb-10">
            Pick the one closest to you. Each path is three short steps and a live demo.
          </p>
          <PathChooser showHeading={false} />
        </div>
      </section>
      <section>
        <div className="container-wide py-12">
          <p className="text-ink-soft leading-relaxed">
            Looking for something specific? Everything else is in{' '}
            <Link href="/docs/" className="prose-link">Docs</Link>.
          </p>
        </div>
      </section>
    </>
  );
}
