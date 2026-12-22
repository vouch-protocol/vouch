import type { Metadata } from 'next';

import StopAnAgentDemo from './StopAnAgentDemo';
import DemoNav from '../DemoNav';
import TryIt from '../TryIt';

export const metadata: Metadata = {
  title: 'Stop an agent with one command',
  description:
    'A company gives an agent permission, the agent passes a part of it on to a helper, and both call your server. Stop the agent with one command and watch both get refused from the next call on. Then undo it, take back one grant only, and see what a damaged file does. Every grant, call and answer is signed and checked for real in your browser.',
};

export default function StopAnAgentPage() {
  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Support · Stopping an agent</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            Stop an agent with one command.
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            You run a server that agents call. One of them starts to do things it should not. You name it once, and
            from its next call on it is refused, together with every agent it passed its permission on to. Nothing is
            started again. Click through the six steps below, and stop one yourself.
          </p>
          <p className="footnote mt-5">
            Every key, signature and answer on this page comes from the Vouch Protocol core compiled to WebAssembly,
            the same code that decides in your server. The keys are made fresh for this visit and thrown away when you
            leave.
          </p>
        </div>
      </section>

      <StopAnAgentDemo />

      <section>
        <div className="container-wide py-16">
          <div className="border-l-2 border-burgundy bg-burgundy/[0.03] px-5 py-4 max-w-prose-wide">
            <p className="text-ink-soft text-[0.95rem] leading-relaxed">
              <strong className="text-ink">What you just proved.</strong> The agent&apos;s signature stayed good the
              whole time. One line in a file on the server was enough to refuse it, and everyone whose permission came
              from it. To take back a grant at every server at once, see{' '}
              <a href="/help/#stop-an-agent" className="prose-link">Stopping an agent or a grant</a>.
            </p>
          </div>
        </div>
      </section>
      <TryIt slug="stop-an-agent" />
      <DemoNav current="/demos/stop-an-agent/" />
    </>
  );
}
