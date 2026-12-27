import type { Metadata } from 'next';

import ReplicaDemo from './ReplicaDemo';
import DemoNav from '../DemoNav';
import TryIt from '../TryIt';

export const metadata: Metadata = {
  title: 'One agent, many copies',
  description:
    'Run three copies of one agent, each with an identity of its own. Watch a copy get refused when it tries to do more than the agent or to pass its permission on, cut one copy off while the others keep working, and see the owners co-sign a critical action live. Every key, grant and answer is made and checked for real in your browser.',
};

export default function ReplicasPage() {
  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Support · Copies of an agent</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            One agent, many copies.
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            You run the same agent as three copies, to keep up with the work. If they shared one identity, your server
            could not tell them apart, and two copies checking in with one key would look like a stolen key. So the
            agent gives each copy an identity of its own. Click through the six steps below.
          </p>
          <p className="footnote mt-5">
            Every key, signature and answer on this page comes from the Vouch Protocol core compiled to WebAssembly,
            the same code that decides in your server. The keys are made fresh for this visit and thrown away when you
            leave.
          </p>
        </div>
      </section>

      <ReplicaDemo />

      <section>
        <div className="container-wide py-16">
          <div className="border-l-2 border-burgundy bg-burgundy/[0.03] px-5 py-4 max-w-prose-wide">
            <p className="text-ink-soft text-[0.95rem] leading-relaxed">
              <strong className="text-ink">What you just proved.</strong> Each copy signed with its own key, under a
              grant from the agent that it could use to act and never to pass on. One line on the server stopped one
              copy and left the others alone. To set it up in your own code, see the{' '}
              <a href="/help/#replica-identities" className="prose-link">help guide</a>, or read{' '}
              <a href="/concepts/replicas/" className="prose-link">Copies of an agent</a>.
            </p>
          </div>
        </div>
      </section>
      <TryIt slug="replicas" />
      <DemoNav current="/demos/replicas/" />
    </>
  );
}
