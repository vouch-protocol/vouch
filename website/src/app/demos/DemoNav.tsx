import Link from 'next/link';
import { STEPS, stepHref } from './path';
import ShareBlock from '@/components/ShareBlock';

/** Previous and next step links at the foot of a demo page. */
export default function DemoNav({ current }: { current: string }) {
  const i = STEPS.findIndex((s) => s.href === current);
  if (i < 0) return null;
  const prev = i > 0 ? STEPS[i - 1] : null;
  const next = i < STEPS.length - 1 ? STEPS[i + 1] : null;
  return (
    <>
    <ShareBlock title={STEPS[i].title} path={current} />
    <section className="border-t border-rule">
      <div className="container-wide py-10">
        <div className="eyebrow mb-4">
          Step {STEPS[i].n} of {STEPS.length} ·{' '}
          <Link href="/demos/" className="prose-link">all demos in order</Link>
        </div>
        <div className="grid gap-4 md:grid-cols-2 max-w-[880px]">
          {prev ? (
            <Link href={stepHref(prev)} className="group block border border-rule px-5 py-4 no-underline">
              <span className="block eyebrow-faint mb-1">&larr; Step {prev.n}</span>
              <span className="block font-serif font-semibold text-ink group-hover:text-burgundy transition-colors">{prev.title}</span>
            </Link>
          ) : (
            <span />
          )}
          {next && (
            <Link href={stepHref(next)} className="group block border border-rule px-5 py-4 no-underline md:text-right">
              <span className="block eyebrow-faint mb-1">Next: step {next.n} &rarr;</span>
              <span className="block font-serif font-semibold text-ink group-hover:text-burgundy transition-colors">{next.title}</span>
            </Link>
          )}
        </div>
      </div>
    </section>
    </>
  );
}
