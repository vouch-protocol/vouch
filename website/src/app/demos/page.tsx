import type { Metadata } from 'next';
import DemosClient from './DemosClient';

export const metadata: Metadata = {
  title: 'Interactive demos',
  description:
    'See Vouch Protocol’s accountable-autonomy controls run in the browser: an agent that must state why before it acts, an irreversible action you can veto during a live challenge window, and a delegation chain whose caveats block an out-of-envelope action two hops down.',
};

export default function DemosPage() {
  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Support · Interactive demos</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            Watch an agent get stopped.
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            You can&apos;t read an AI agent&apos;s mind, and you can&apos;t pre-approve every action it invents. So Vouch does
            what every institution has always done with authorized actors: it makes each action state its reason, slows
            down the irreversible ones, and keeps a veto. All three run below, on real credential shapes.
          </p>
          <p className="footnote mt-5">
            Every verdict here mirrors the shipped SDK modules
            {' '}<code className="font-mono text-[0.85em]">vouch.profiles.reasoning</code>,
            {' '}<code className="font-mono text-[0.85em]">vouch.profiles.reasoning.deliberation</code>,
            {' '}<code className="font-mono text-[0.85em]">vouch.profiles.reasoning.caveats</code>,
            {' '}<code className="font-mono text-[0.85em]">vouch.profiles.media.provenance</code>,
            {' '}<code className="font-mono text-[0.85em]">vouch.accountability.transparency</code>, and
            {' '}<code className="font-mono text-[0.85em]">vouch.status.authority</code>. Disclosed as PAD-043, PAD-045, PAD-085, and PAD-086.
          </p>
        </div>
      </section>

      <DemosClient />

      <section>
        <div className="container-wide py-16">
          <div className="border-l-2 border-burgundy bg-burgundy/[0.03] px-5 py-4 max-w-prose-wide">
            <p className="text-ink-soft text-[0.95rem] leading-relaxed">
              <strong className="text-ink">Run it yourself.</strong> Each demo maps to a runnable example in the repo:
              {' '}<code className="font-mono text-[0.85em]">examples/reasoned_action_demo.py</code>,
              {' '}<code className="font-mono text-[0.85em]">examples/deliberation_demo.py</code>,
              {' '}<code className="font-mono text-[0.85em]">examples/caveats_demo.py</code>, and
              {' '}<code className="font-mono text-[0.85em]">examples/authority_freshness_demo.py</code>. See the{' '}
              <a href="/help/" className="prose-link">guides</a> for the full walkthrough.
            </p>
            <p className="text-ink-soft text-[0.95rem] leading-relaxed mt-3">
              <strong className="text-ink">More live crypto.</strong> The{' '}
              <a href="/demos/root-of-trust/" className="prose-link">Root of Trust demo</a> signs and verifies a machine
              identity chain in your browser, pinning one root DID. The{' '}
              <a href="/demos/transparency/" className="prose-link">AI transparency marking demo</a> signs a
              machine-readable disclosure of an output's AI origin and verifies it live. The{' '}
              <a href="/demos/halos/" className="prose-link">Halos safety-evidence demo</a> records a robot's safety
              events into a tamper-evident black-box, seals and verifies the record, and rejects a tampered one. The{' '}
              <a href="/demos/delegation/" className="prose-link">delegation chain demo</a> verifies a grant that
              narrows at every hop and refuses each attempt to go beyond it. The{' '}
              <a href="/demos/validity/" className="prose-link">credential validity demo</a> signs a credential for as
              long as you ask and shows it stop verifying when its time is up. The{' '}
              <a href="/demos/first-run/" className="prose-link">first signed agent action demo</a> walks the terminal
              journey step by step: make an identity, sign a payment, trust the agent, and watch tampering get refused.
            </p>
          </div>
        </div>
      </section>
    </>
  );
}
