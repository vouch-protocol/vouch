import type { Metadata } from 'next';

import { Envelope } from '../DemosClient';
import DemoNav from '../DemoNav';
import TryIt from '../TryIt';

export const metadata: Metadata = {
  title: 'Delegation envelope demo',
  description: "A limit set at the top still holds for an agent two steps down the chain. Runs in your browser.",
};

export default function Page() {
  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Support · Interactive demos</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            Keep a rule binding two hops down.
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            A limit set at the top of a delegation chain travels down with every grant. Here a rule the CEO sets still stops an agent two steps further down.
          </p>
        </div>
      </section>

      <section className="border-b border-rule">
        <div className="container-wide py-16">
          <Envelope />
        </div>
      </section>

      <TryIt slug="envelope" />
      <DemoNav current="/demos/envelope/" />
    </>
  );
}
