import type { Metadata } from 'next';
import Link from 'next/link';
import DemosClient from './DemosClient';
import { PATH } from './path';

export const metadata: Metadata = {
  title: 'Interactive demos',
  description:
    'Try Vouch Protocol in your browser, one step at a time: sign your first agent action, set how long it lasts, pass on permission, show who stands behind an agent, keep trust current, keep a veto, and prove what happened.',
};

export default function DemosPage() {
  let n = 0;
  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Support · Interactive demos</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            Try Vouch Protocol, one step at a time.
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose mb-5">
            New here? Start at step 1 and go in order. Each demo builds on the one before: first an agent signs what
            it does, then you limit what it may do, then you keep trust current while it runs, and last you prove
            what happened.
          </p>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            Every demo runs in your browser with throwaway keys, so nothing you do here touches a real identity. For
            the ideas behind each step, see{' '}
            <Link href="/concepts/" className="prose-link">Concepts explained</Link>.
          </p>
        </div>
      </section>

      <section className="border-b border-rule">
        <div className="container-wide py-14">
          {PATH.map((part) => (
            <div key={part.label} className="max-w-[880px] mb-12 last:mb-0">
              <div className="eyebrow mb-2">{part.label}</div>
              <h2 className="font-serif font-semibold text-ink tracking-tight text-[1.5rem] mb-4">{part.title}</h2>
              <ol className="list-none border-t border-rule">
                {part.steps.map((step) => {
                  n += 1;
                  return (
                    <li key={step.href} className="border-b border-rule">
                      <Link
                        href={step.href}
                        className="group grid grid-cols-[2.5rem_1fr_auto] md:grid-cols-[3.5rem_1fr_auto] gap-x-4 py-5 no-underline"
                      >
                        <span
                          className="font-serif font-semibold text-burgundy text-[1.4rem] md:text-[1.6rem] leading-none"
                          aria-hidden="true"
                        >
                          {String(n).padStart(2, '0')}
                        </span>
                        <span className="min-w-0">
                          <span className="block font-serif font-semibold text-ink text-[1.15rem] tracking-tight group-hover:text-burgundy transition-colors">
                            {step.title}
                          </span>
                          <span className="block text-ink-soft leading-relaxed mt-1">{step.line}</span>
                        </span>
                        <span aria-hidden="true" className="text-burgundy self-center transition-transform group-hover:translate-x-1">
                          {step.href.startsWith('#') ? '↓' : '→'}
                        </span>
                      </Link>
                    </li>
                  );
                })}
              </ol>
            </div>
          ))}
        </div>
      </section>

      <DemosClient />

      <section className="border-t border-rule">
        <div className="container-wide py-16">
          <div className="border-l-2 border-burgundy bg-burgundy/[0.03] px-5 py-4 max-w-prose-wide">
            <p className="text-ink-soft text-[0.95rem] leading-relaxed">
              <strong className="text-ink">Run it yourself.</strong> Steps 6 to 9 each have a runnable example in the
              repo:
              {' '}<code className="font-mono text-[0.85em]">examples/authority_freshness_demo.py</code>,
              {' '}<code className="font-mono text-[0.85em]">examples/reasoned_action_demo.py</code>,
              {' '}<code className="font-mono text-[0.85em]">examples/deliberation_demo.py</code> and
              {' '}<code className="font-mono text-[0.85em]">examples/caveats_demo.py</code>. The{' '}
              <a href="/help/" className="prose-link">Help guides</a> walk through each one.
            </p>
          </div>
        </div>
      </section>
    </>
  );
}
