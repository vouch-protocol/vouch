import type { Metadata } from 'next';
import Link from 'next/link';
import { notFound } from 'next/navigation';
import ShareBlock from '@/components/ShareBlock';
import ConceptBody from '../ConceptBody';
import ConceptMap from '../ConceptMap';
import FlowDiagram, { inline } from '../FlowDiagram';
import AtAGlanceView from '../AtAGlanceView';
import CardScreen from '../CardScreen';
import LongSessionPicture from '../LongSessionPicture';
import NotCovered from '../NotCovered';
import ReplicaPicture from '../ReplicaPicture';
import SwarmPicture from '../SwarmPicture';
import { CONCEPTS, getConcept } from '../concepts-data';

export const dynamicParams = false;

export function generateStaticParams() {
  return CONCEPTS.map((c) => ({ concept: c.id }));
}

export function generateMetadata({ params }: { params: { concept: string } }): Metadata {
  const concept = getConcept(params.concept);
  if (!concept) return {};
  return { title: `${concept.title}: concepts explained`, description: concept.line };
}

export default function ConceptPage({ params }: { params: { concept: string } }) {
  const concept = getConcept(params.concept);
  if (!concept) notFound();

  const index = CONCEPTS.findIndex((c) => c.id === concept.id);
  const prev = index > 0 ? CONCEPTS[index - 1] : undefined;
  const next = index < CONCEPTS.length - 1 ? CONCEPTS[index + 1] : undefined;

  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">
            <Link href="/concepts/" className="no-underline hover:underline">
              Concepts explained
            </Link>{' '}
            · {String(index + 1).padStart(2, '0')} · {concept.title}
          </div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)] max-w-[880px]">
            {concept.question}
          </h1>
          <p className="text-ink-soft text-[1.1rem] leading-relaxed max-w-prose">{inline(concept.intro)}</p>
        </div>
      </section>

      <section className="border-b border-rule">
        <div className="container-wide py-10 md:py-12">
          <ConceptMap highlight={concept.id} />
        </div>
      </section>

      {concept.flow && (
        <section className="border-b border-rule">
          <div className="container-wide py-10 md:py-12">
            <FlowDiagram steps={concept.flow} title="How it flows, step by step" id={`flow-${concept.id}`} />
          </div>
        </section>
      )}

      {concept.picture === 'replicas' && (
        <section className="border-b border-rule">
          <div className="container-wide py-10 md:py-12">
            <ReplicaPicture />
          </div>
        </section>
      )}

      {(concept.picture === 'swarm' || concept.picture === 'long-session') && (
        <section className="border-b border-rule">
          <div className="container-wide py-10 md:py-12">
            {concept.picture === 'swarm' ? <SwarmPicture /> : <LongSessionPicture />}
          </div>
        </section>
      )}

      {concept.screen && (
        <section className="border-b border-rule">
          <div className="container-wide py-10 md:py-12">
            <CardScreen text={concept.screen.text} caption={concept.screen.caption} />
          </div>
        </section>
      )}

      {concept.card && (
        <section className="border-b border-rule">
          <div className="container-wide py-10 md:py-12">
            <div className="max-w-prose">
              <AtAGlanceView card={concept.card} />
            </div>
          </div>
        </section>
      )}

      <section className="border-b border-rule">
        <div className="container-wide py-10 md:py-12">
          <article className="max-w-prose">
            <ConceptBody body={concept.body} />
          </article>
          {concept.notCovered && (
            <div className="mt-10">
              <NotCovered items={concept.notCovered} />
            </div>
          )}
        </div>
      </section>

      <section className="border-b border-rule">
        <div className="container-wide py-14">
          <div className="eyebrow mb-5">Go deeper</div>
          <ul className="list-none grid sm:grid-cols-2 gap-x-8 gap-y-3 max-w-[880px]">
            {concept.related.map((link) => (
              <li key={link.href + link.label}>
                {link.href.startsWith('http') ? (
                  <a
                    href={link.href}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-ink-soft hover:text-burgundy no-underline border-b border-rule hover:border-burgundy transition-colors"
                  >
                    {link.label} &rarr;
                  </a>
                ) : (
                  <Link
                    href={link.href}
                    className="text-ink-soft hover:text-burgundy no-underline border-b border-rule hover:border-burgundy transition-colors"
                  >
                    {link.label} &rarr;
                  </Link>
                )}
              </li>
            ))}
          </ul>
        </div>
      </section>

      <section>
        <div className="container-wide py-12">
          <nav aria-label="More concepts" className="grid sm:grid-cols-2 gap-4 max-w-[880px]">
            {prev ? (
              <Link
                href={`/concepts/${prev.id}/`}
                className="flex flex-col p-5 border border-rule bg-parchment-warm no-underline hover:border-burgundy transition-colors"
              >
                <span className="eyebrow mb-1">&larr; Previous</span>
                <span className="font-serif font-semibold text-ink text-[1.15rem] tracking-tight">{prev.title}</span>
              </Link>
            ) : (
              <span className="hidden sm:block" />
            )}
            {next ? (
              <Link
                href={`/concepts/${next.id}/`}
                className="flex flex-col p-5 border border-rule bg-parchment-warm no-underline hover:border-burgundy transition-colors sm:text-right"
              >
                <span className="eyebrow mb-1">Next &rarr;</span>
                <span className="font-serif font-semibold text-ink text-[1.15rem] tracking-tight">{next.title}</span>
              </Link>
            ) : (
              <Link
                href="/concepts/"
                className="flex flex-col p-5 border border-rule bg-parchment-warm no-underline hover:border-burgundy transition-colors sm:text-right"
              >
                <span className="eyebrow mb-1">Back to the list &rarr;</span>
                <span className="font-serif font-semibold text-ink text-[1.15rem] tracking-tight">All concepts</span>
              </Link>
            )}
          </nav>
        </div>
      </section>

      <ShareBlock title={concept.question} path={`/concepts/${concept.id}/`} />
    </>
  );
}
