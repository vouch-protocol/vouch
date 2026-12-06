import type { Metadata } from 'next';

import { ReasonedAction } from '../DemosClient';
import DemoNav from '../DemoNav';
import TryIt from '../TryIt';

export const metadata: Metadata = {
  title: 'Reasoned action demo',
  description: "An agent states its reason before it acts, and can't change it afterwards. Runs in your browser.",
};

export default function Page() {
  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Support · Interactive demos</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            Make every action say why.
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            Before the agent acts, it states its reason and seals it. Anyone checking later sees the reason it gave at the time, and the agent can&apos;t swap in a better one afterwards.
          </p>
        </div>
      </section>

      <section className="border-b border-rule">
        <div className="container-wide py-16">
          <ReasonedAction />
        </div>
      </section>

      <TryIt slug="reasoned-action" />
      <DemoNav current="/demos/reasoned-action/" />
    </>
  );
}
