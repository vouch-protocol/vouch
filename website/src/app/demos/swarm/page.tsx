import type { Metadata } from 'next';

import SwarmDemo from './SwarmDemo';
import DemoNav from '../DemoNav';

export const metadata: Metadata = {
  title: 'One prompt, 20 helpers, one limit: a swarm of agents under one job card',
  description:
    'You check one job card, drafted from your prompt, and your agent makes 20 helpers. They try 100 customer lookups at a limit of 20, and 20 go through. A helper that keeps trying what the card does not allow is paused alone, a second one pauses the whole job until you sign a go-on, a deploy waits for your yes, a helper that goes quiet is stopped alone, and one stop reaches every agent. Every key, heartbeat, live pass, signature, count and answer comes from the Vouch Protocol core running in your browser.',
};

export default function SwarmPage() {
  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Support · Swarms of agents</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            One prompt, 20 helpers, one limit.
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            You give your agent one prompt, and you say yes to one job card. The agent makes 20 helpers. Together they
            try 100 customer lookups, but you allowed 20. How many get through? Click through the steps below to find
            out, and to see what happens when helpers keep trying what the card does not allow, when one goes quiet, and
            when you stop the whole job.
          </p>
          <p className="footnote mt-5">
            Every key, heartbeat, live pass, signature, count and answer on this page comes from the Vouch Protocol core
            compiled to WebAssembly, the same rules a guard and a vitals service run. This page plays the guard, the
            vitals service and the counter, and keeps a clock of its own so you don&apos;t have to wait. The keys are made
            fresh for this visit and thrown away when you leave.
          </p>
        </div>
      </section>

      <SwarmDemo />

      <section>
        <div className="container-wide py-16">
          <div className="border-l-2 border-burgundy bg-burgundy/[0.03] px-5 py-4 max-w-prose-wide">
            <p className="text-ink-soft text-[0.95rem] leading-relaxed">
              <strong className="text-ink">What you just proved.</strong> One signed card held every agent to one shared
              count, and each call was checked against your key, the helper&apos;s own key and a fresh live pass. Helpers that kept trying what the card does not allow
              were paused until your signed word let them go on. A helper that stopped sending heartbeats lost its live
              pass while the others carried on, and one stop signed by your
              key refused every agent from the next call on. To do the same on your computer, see{' '}
              <a href="/help/#job-cards" className="prose-link">Job cards for swarms of agents</a>, and for the ideas,{' '}
              <a href="/concepts/swarms/" className="prose-link">Swarms of agents</a>.
            </p>
          </div>
        </div>
      </section>
      <DemoNav current="/demos/swarm/" />
    </>
  );
}
