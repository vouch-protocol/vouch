import type { Metadata } from 'next';

import JobCardDemo from './JobCardDemo';
import DemoNav from '../DemoNav';

export const metadata: Metadata = {
  title: 'Approve the job once: one job card for a family of agents',
  description:
    'You check one job card, drafted from your prompt, and say yes once. Your agent makes helpers, and the whole family shares one limit of 20 different customers. Other work carries on, and a deploy waits for your yes to that one call. Every key, signature, count and answer comes from the Vouch Protocol core running in your browser.',
};

export default function JobCardPage() {
  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Support · Swarms of agents</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            Approve the job once. Every helper stays inside it.
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            You give your agent one prompt. It becomes a job card: what the agent is free to do, what it may do only so
            many times, and what it must ask you about first. You say yes once. Then your agent makes helpers, and the
            whole family works under that one card, with one set of limits. Click through the five steps below.
          </p>
          <p className="footnote mt-5">
            Every key, signature, count and answer on this page comes from the Vouch Protocol core compiled to
            WebAssembly, the same rules a guard runs in front of your tools. This page plays the guard and the counter.
            The keys are made fresh for this visit and thrown away when you leave.
          </p>
        </div>
      </section>

      <JobCardDemo />

      <section>
        <div className="container-wide py-16">
          <div className="border-l-2 border-burgundy bg-burgundy/[0.03] px-5 py-4 max-w-prose-wide">
            <p className="text-ink-soft text-[0.95rem] leading-relaxed">
              <strong className="text-ink">What you just proved.</strong> One signed card held four agents to one limit
              of 20 different customers, between them. Reaching it stopped that one kind of call, and the tests and the
              one email went on. The deploy ran only after your own key said yes to that exact call. To do the same on
              your computer, see <a href="/help/#job-cards" className="prose-link">Job cards for swarms of agents</a>,
              and for the ideas, <a href="/concepts/swarms/" className="prose-link">Swarms of agents</a>.
            </p>
          </div>
        </div>
      </section>
      <DemoNav current="/demos/job-card/" />
    </>
  );
}
