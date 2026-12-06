import type { Metadata } from 'next';
import Link from 'next/link';
import { CONCEPTS } from './concepts-data';

export const metadata: Metadata = {
  title: 'Concepts explained',
  description:
    'The core ideas of Vouch Protocol, one page each, in plain words: identity, signing, trust, organisations, delegation, revocation, keys, heartbeats, guards, audit trails, post-quantum signatures and versions.',
};

export default function ConceptsPage() {
  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Concepts explained</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            The ideas behind Vouch Protocol, one at a time.
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose mb-5">
            Each page takes one question you would ask and answers it in depth. It starts from what you
            probably already know, walks through what happens step by step, shows the attack it stops, and
            ends with the question an operator at scale would ask.
          </p>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            Read them in order for the full picture, or jump to the one you need. For commands and code, the{' '}
            <Link href="/help/" className="prose-link">Help guides</Link> go step by step, and the{' '}
            <Link href="/faq/" className="prose-link">FAQ</Link> has the short answers.
          </p>
        </div>
      </section>

      <section>
        <div className="container-wide py-14">
          <ol className="list-none max-w-[880px] border-t border-rule">
            {CONCEPTS.map((concept, i) => (
              <li key={concept.id} className="border-b border-rule">
                <Link
                  href={`/concepts/${concept.id}/`}
                  className="group grid grid-cols-[2.5rem_1fr_auto] md:grid-cols-[3.5rem_1fr_auto] gap-x-4 py-6 no-underline"
                >
                  <span
                    className="font-serif font-semibold text-burgundy text-[1.5rem] md:text-[1.8rem] leading-none"
                    aria-hidden="true"
                  >
                    {String(i + 1).padStart(2, '0')}
                  </span>
                  <span className="min-w-0">
                    <span className="block font-serif font-semibold text-ink text-[1.25rem] tracking-tight group-hover:text-burgundy transition-colors">
                      {concept.title}
                    </span>
                    <span className="block text-ink-soft leading-relaxed mt-1">{concept.line}</span>
                  </span>
                  <span aria-hidden="true" className="text-burgundy self-center transition-transform group-hover:translate-x-1">
                    &rarr;
                  </span>
                </Link>
              </li>
            ))}
          </ol>
        </div>
      </section>
    </>
  );
}
