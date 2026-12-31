import React from 'react';

import DemoNav from '../DemoNav';

/** The page around a demo: what you will see, the demo, what you proved, and the next step. */
export default function DemoPage({
  current,
  eyebrow,
  title,
  intro,
  note,
  proved,
  keys = true,
  children,
}: {
  current: string;
  eyebrow: string;
  title: string;
  /** One plain sentence saying what the visitor will see, and what follows. */
  intro: React.ReactNode;
  /** What is real on this page, and what the page only plays. */
  note: string;
  proved: React.ReactNode;
  /** False for a demo that makes no keys. */
  keys?: boolean;
  children: React.ReactNode;
}) {
  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Support · {eyebrow}</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            {title}
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">{intro}</p>
          <p className="footnote mt-5">
            {note} Every {keys ? 'key, signature and answer' : 'answer'} comes from the Vouch Protocol core compiled to
            WebAssembly, running in your browser.
            {keys && ' The keys are made fresh for this visit and thrown away when you leave.'}
          </p>
        </div>
      </section>

      {children}

      <section>
        <div className="container-wide py-16">
          <div className="border-l-2 border-burgundy bg-burgundy/[0.03] px-5 py-4 max-w-prose-wide">
            <p className="text-ink-soft text-[0.95rem] leading-relaxed">
              <strong className="text-ink">What you just proved.</strong> {proved}
            </p>
          </div>
        </div>
      </section>
      <DemoNav current={current} />
    </>
  );
}
