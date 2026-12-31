import type { Metadata } from 'next';

import FirstRunDemo from './FirstRunDemo';
import DemoNav from '../DemoNav';
import { highlight } from '@/components/highlight';

export const metadata: Metadata = {
  title: 'Your first signed agent action',
  description:
    'Give an agent an identity, sign a payment, and watch a verifier on another machine refuse it until it is told to trust that agent. Then change the amount, forge the signer and let the credential run out, and watch each one get refused. Every step signs and checks for real in your browser with the Vouch Protocol core, and matches a command you can run in your terminal.',
};

export default function FirstRunDemoPage() {
  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Support · First run demos</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            Your first signed agent action.
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            An agent is about to pay an invoice. Before it does, it signs what it is about to do. Someone else, on
            another machine, checks that signature and decides whether to let the payment through. Click through the
            seven steps below. Each one does the real thing in your browser, and each one shows the terminal command
            that does the same on your own computer.
          </p>
          <p className="footnote mt-5">
            Every key, signature and verdict on this page comes from the Vouch Protocol core compiled to WebAssembly,
            the same code that runs under the <code className="font-mono text-[0.85em]">vouch</code> command line. The
            keys are made fresh for this visit and thrown away when you leave.
          </p>
        </div>
      </section>

      <FirstRunDemo />

      <section>
        <div className="container-wide py-16">
          <div className="border-l-2 border-burgundy bg-burgundy/[0.03] px-5 py-4 max-w-prose-wide">
            <p className="text-ink-soft text-[0.95rem] leading-relaxed">
              <strong className="text-ink">What you just proved.</strong> A signed action passes only when it comes
              from an agent the verifier chose to trust, says exactly what that agent signed, and is still inside its
              time, and a changed amount, a borrowed name or an old credential each get refused.
            </p>
          </div>

          <div className="mt-10 max-w-prose-wide">
            <h2 className="font-serif font-semibold text-ink text-[1.35rem] mb-3">Do it in your terminal</h2>
            <p className="text-ink-soft text-[0.95rem] leading-relaxed mb-4">
              The same story, on your own computer. The agent and the verifier each run their own commands.
            </p>
            <pre className="text-[0.82rem] leading-relaxed whitespace-pre-wrap break-all">
              {highlight([
                '# on the agent’s machine',
                'pip install vouch-protocol',
                'vouch init',
                'vouch whoami --mldsa-key',
                'vouch sign \'{"action": "pay", "target": "billing-api", "resource": "invoices/42", "amount": 50, "currency": "USD"}\' --json > credential.json',
                '',
                '# on the verifier’s machine, with a copy of credential.json',
                'pip install vouch-protocol',
                'vouch verify credential.json',
                'vouch trust <the DID that vouch init printed> --mldsa-key <that DID>=<what vouch whoami --mldsa-key printed>',
                'vouch verify credential.json',
              ].join('\n'), 'bash')}
            </pre>
            <p className="footnote mt-4">
              Only one computer? Put <code className="font-mono text-[0.85em]">VOUCH_DIR=verifier</code> in front of
              the verifier&apos;s commands so they run as a separate machine. The agent&apos;s own machine already trusts
              the identity it made. Run the last verify within five minutes of signing, or sign again.
            </p>
          </div>
        </div>
      </section>
      <DemoNav current="/demos/first-run/" />
    </>
  );
}
