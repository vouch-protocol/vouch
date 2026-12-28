import type { Metadata } from 'next';

import PostQuantumDemos from './PostQuantumDemos';
import DemoNav from '../DemoNav';

export const metadata: Metadata = {
  title: 'Post-quantum signatures demo',
  description:
    'Sign one credential with Ed25519, then with a second ML-DSA-44 proof, then with an SLH-DSA proof, all in your browser with Vouch Protocol. Change one byte or strip a proof and watch the check refuse.',
};

export default function PostQuantumDemoPage() {
  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Support · Post-quantum demo</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            Two locks on one credential.
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            A large enough quantum computer could forge today&apos;s signatures. So Vouch Protocol can put a second,
            post-quantum signature on the same credential. Say an agent signs a payment of invoice 42: one check reads
            the everyday signature, another reads the new one, and a verifier that asks for both needs both to pass.
          </p>
          <p className="footnote mt-5">
            Everything below runs in your browser through the Vouch Protocol core. All keys are throwaway.
          </p>
        </div>
      </section>

      <PostQuantumDemos />

      <section>
        <div className="container-wide py-16">
          <div className="border-l-2 border-burgundy bg-burgundy/[0.03] px-5 py-4 max-w-prose-wide">
            <p className="text-ink-soft text-[0.95rem] leading-relaxed">
              <strong className="text-ink">Use it in your code.</strong> The{' '}
              <a href="/help/#hybrid-pq" className="prose-link">post-quantum signing guide</a> shows the calls for
              Python, TypeScript and Go.
            </p>
          </div>
        </div>
      </section>
      <DemoNav current="/demos/post-quantum/" />
    </>
  );
}
