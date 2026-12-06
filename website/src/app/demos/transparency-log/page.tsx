import type { Metadata } from 'next';

import { Transparency } from '../DemosClient';
import DemoNav from '../DemoNav';
import TryIt from '../TryIt';

export const metadata: Metadata = {
  title: 'Transparency log demo',
  description: "Every action goes on a log that can't be hidden or edited later. Runs in your browser.",
};

export default function Page() {
  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Support · Interactive demos</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            A log nobody can rewrite.
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            Every action goes onto a log that anyone can check. Once an entry is there, it can&apos;t be hidden or edited without the check failing.
          </p>
        </div>
      </section>

      <section className="border-b border-rule">
        <div className="container-wide py-16">
          <Transparency />
        </div>
      </section>

      <TryIt slug="transparency-log" />
      <DemoNav current="/demos/transparency-log/" />
    </>
  );
}
