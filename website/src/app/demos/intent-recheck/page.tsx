import type { Metadata } from 'next';

import { IntentRecheck } from '../DemosClient';
import DemoNav from '../DemoNav';
import TryIt from '../TryIt';

export const metadata: Metadata = {
  title: 'Intent recheck demo',
  description: "An agent can't seal its intent early and use that seal much later. Runs in your browser.",
};

export default function Page() {
  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Support · Interactive demos</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            Recheck intent at the moment of action.
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            A heartbeat proves an agent is still running. It doesn&apos;t prove the agent still means to do this action. Here the verifier asks for an intent sealed after the last heartbeat, so an old seal can&apos;t be used later.
          </p>
        </div>
      </section>

      <section className="border-b border-rule">
        <div className="container-wide py-16">
          <IntentRecheck />
        </div>
      </section>

      <TryIt slug="intent-recheck" />
      <DemoNav current="/demos/intent-recheck/" />
    </>
  );
}
