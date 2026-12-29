import type { Metadata } from 'next';

import { AuthorityFreshness } from '../DemosClient';
import DemoNav from '../DemoNav';
import TryIt from '../TryIt';

export const metadata: Metadata = {
  title: 'Authority freshness demo',
  description: "Suspend an agent and watch a guard that requires a live pass refuse its old ones at once. Runs in your browser.",
};

export default function Page() {
  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Support · Interactive demos</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            Stop an agent the moment its authority changes.
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            An agent can hold a live pass that is still in date when its owner suspends it. Here the authority behind the agent bumps a counter, and the guard refuses the old live pass at once instead of waiting for it to run out. This applies where the guard requires a live pass.
          </p>
        </div>
      </section>

      <section className="border-b border-rule">
        <div className="container-wide py-16">
          <AuthorityFreshness />
        </div>
      </section>

      <TryIt slug="authority-freshness" />
      <DemoNav current="/demos/authority-freshness/" />
    </>
  );
}
