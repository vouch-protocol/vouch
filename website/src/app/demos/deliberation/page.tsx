import type { Metadata } from 'next';

import { Deliberation } from '../DemosClient';
import DemoNav from '../DemoNav';
import TryIt from '../TryIt';

export const metadata: Metadata = {
  title: 'Deliberation demo',
  description: "A risky action waits for a short window, and you can stop it. Runs in your browser.",
};

export default function Page() {
  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Support · Interactive demos</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            Make irreversible actions wait for a veto.
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            Some actions can&apos;t be undone, like a large payment. Here the action waits for a short window first, and you can veto it before it runs.
          </p>
        </div>
      </section>

      <section className="border-b border-rule">
        <div className="container-wide py-16">
          <Deliberation />
        </div>
      </section>

      <TryIt slug="deliberation" />
      <DemoNav current="/demos/deliberation/" />
    </>
  );
}
