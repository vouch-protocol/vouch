import type { Metadata } from 'next';

import PacingDemos from './PacingDemos';
import DemoNav from '../DemoNav';
import TryIt from '../TryIt';

export const metadata: Metadata = {
  title: 'Pacing interactive demos',
  description:
    'See Vouch Protocol pacing checks run in the browser: a wait before a step up in capability that anyone can check, safety thresholds a lab commits to before testing and opens one at a time, and a training step allowed only with enough signed human review behind it.',
};

export default function PacingDemosPage() {
  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Support · Pacing demos</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            Prove you kept to an agreed pace.
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            Say a group of AI labs agree to slow down a little. How does one lab show it kept its word, to someone who
            cannot see inside? With signed records anyone can check. Here are three of the rules: a step up in
            capability waits first, the lines that mean &ldquo;stop&rdquo; are fixed before testing, and enough people
            review each step. All three run for real in your browser, with throwaway keys made on this page.
          </p>
          <p className="footnote mt-5">
            These demos run the same checks as
            {' '}<code className="font-mono text-[0.85em]">vouch.profiles.pacing</code> in Python, through the Vouch
            Protocol core compiled to WebAssembly. The pacing checks are in every SDK from 5.0.0: Python,
            TypeScript, Go, Rust, C++, .NET, Java and Swift. New in 5.1.0: a pacing record can carry a
            second signature, one made to hold up against a quantum computer.
          </p>
        </div>
      </section>

      <PacingDemos />

      <section>
        <div className="container-wide py-16">
          <div className="border-l-2 border-burgundy bg-burgundy/[0.03] px-5 py-4 max-w-prose-wide">
            <p className="text-ink-soft text-[0.95rem] leading-relaxed">
              <strong className="text-ink">Run it yourself.</strong> This page calls one function of the WebAssembly
              package <code className="font-mono text-[0.85em]">@vouch-protocol-official/core-wasm</code>,
              {' '}<code className="font-mono text-[0.85em]">limitsRules</code> (in the package from 5.0.0),
              with the rule&apos;s name, such as
              {' '}<code className="font-mono text-[0.85em]">pacing.fuse.verify</code>. New in 5.1.0, the MCP server
              can run three of these checks too. See the <a href="/help/#pacing-profile-overview" className="prose-link">guide</a> for
              the whole Pacing Profile.
            </p>
          </div>
        </div>
      </section>
      <TryIt slug="pacing" />
      <DemoNav current="/demos/pacing/" />
    </>
  );
}
