import type { Metadata } from 'next';

import { Provenance } from '../DemosClient';
import DemoNav from '../DemoNav';
import TryIt from '../TryIt';

export const metadata: Metadata = {
  title: 'Output provenance demo',
  description: "Show that an output came from this model, on this input. Runs in your browser.",
};

export default function Page() {
  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Support · Interactive demos</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            Prove where an output came from.
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            An agent&apos;s output carries a signed record of the model and the input that produced it. Change the output or claim a different model, and the check fails.
          </p>
        </div>
      </section>

      <section className="border-b border-rule">
        <div className="container-wide py-16">
          <Provenance />
        </div>
      </section>

      <TryIt slug="provenance" />
      <DemoNav current="/demos/provenance/" />
    </>
  );
}
