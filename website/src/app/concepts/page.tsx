import type { Metadata } from 'next';
import Link from 'next/link';
import ShareBlock from '@/components/ShareBlock';
import ConceptMap from './ConceptMap';
import FlowDiagram from './FlowDiagram';
import { CONCEPTS, PARTS, REQUEST_FLOW } from './concepts-data';

export const metadata: Metadata = {
  title: 'Concepts explained',
  description:
    'The core ideas and parts of Vouch Protocol, one page each, in plain words: identity, signing, trust, organisations, delegation, revocation, keys, heartbeats, policy, guards, vouch connect, the MCP signer, the sidecar, audit trails, post-quantum signatures and versions.',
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
            Each page asks one question and answers it in the first lines. A diagram then shows who does
            what, and what passes between them. After that come an example, the attack it stops, and an
            everyday picture.
          </p>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            Read them in order for the full picture, or jump to the one you need. For commands and code, the{' '}
            <Link href="/help/" className="prose-link">Help guides</Link> go step by step, and the{' '}
            <Link href="/faq/" className="prose-link">FAQ</Link> has the short answers.
          </p>
        </div>
      </section>

      <section className="border-b border-rule">
        <div className="container-wide py-10 md:py-14">
          <ConceptMap />
        </div>
      </section>

      <section className="border-b border-rule" aria-labelledby="the-parts">
        <div className="container-wide py-14">
          <h2
            id="the-parts"
            className="font-serif font-semibold text-ink text-[1.6rem] tracking-tight mb-3 scroll-mt-24"
          >
            The parts, at a glance
          </h2>
          <p className="text-ink-soft leading-relaxed max-w-prose mb-6">
            Vouch Protocol has a few parts. Some run on the agent&apos;s side. Some run on the server&apos;s side,
            where the tools are. The owner decides who may do what.
          </p>
          <div className="overflow-x-auto max-w-[880px] mb-10">
            <table className="w-full text-left text-[0.95rem] border-collapse">
              <thead>
                <tr className="border-b border-rule">
                  <th className="py-2 pr-4 font-semibold text-ink">Part</th>
                  <th className="py-2 pr-4 font-semibold text-ink">Its job</th>
                  <th className="py-2 font-semibold text-ink">Who runs it</th>
                </tr>
              </thead>
              <tbody>
                {PARTS.map((part) => (
                  <tr key={part.name} className="border-b border-rule-light align-top">
                    <td className="py-2 pr-4">
                      <Link href={part.href} className="prose-link">
                        {part.name}
                      </Link>
                    </td>
                    <td className="py-2 pr-4 text-ink-soft leading-relaxed">{part.job}</td>
                    <td className="py-2 text-ink-soft leading-relaxed">{part.who}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <FlowDiagram steps={REQUEST_FLOW} title="One call, from the agent, through the guard, to the tool" />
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

      <ShareBlock title="Vouch Protocol concepts, explained" path="/concepts/" />
    </>
  );
}
