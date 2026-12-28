import Link from 'next/link';
import type { Metadata } from 'next';
import { FEATURES } from './features';
import LanguageTable from './LanguageTable';
import ShareBlock from '@/components/ShareBlock';

export const metadata: Metadata = {
  title: 'Capabilities',
  description:
    'The technical view of what Vouch Protocol provides, with the part of the specification each capability comes from.',
};

export default function CapabilitiesPage() {
  return (
    <main className="min-h-screen bg-parchment text-ink">
      <div className="container-wide py-16 md:py-24">
        <header className="mb-12">
          <p className="eyebrow text-burgundy mb-3">For engineers</p>
          <h1 className="font-serif text-[2.2rem] md:text-[2.8rem] leading-tight tracking-tight mb-4">
            Every capability, in detail
          </h1>
          <p className="font-serif italic text-ink-soft text-[1.1rem] max-w-prose leading-relaxed">
            The technical view of what Vouch Protocol provides, with the part of the specification each
            one comes from. For the short version, start with{' '}
            <Link href="/" className="text-burgundy no-underline border-b border-burgundy">
              what it does for you
            </Link>
            .
          </p>
        </header>
        <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-10">
          {FEATURES.map((feature) => (
            <div key={feature.title} className="feature-card">
              <div className="eyebrow-faint mb-2">{feature.num}</div>
              <h2 className="font-serif font-semibold text-[1.25rem] mb-3 tracking-tight">{feature.title}</h2>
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
        <LanguageTable />
      </div>
      <ShareBlock title="Vouch Protocol: every capability, in detail" path="/capabilities/" />
    </main>
  );
}
