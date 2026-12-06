'use client';

import { useState } from 'react';
import { loadVouchCore, type VouchCore } from '@/lib/vouch-core';
import { highlight } from './highlight';

/**
 * "Sign your first agent action": the home page's hands-on moment. One click
 * makes a throwaway did:key in the browser and signs a small Vouch Credential
 * with the real Vouch Protocol core (WebAssembly). A second click changes one
 * letter of the signed text and checks the same signature again, which fails.
 * Nothing is faked: every verdict shown is the core's own answer.
 */

const ALLOW = '#3f7d55';
const DENY = 'rgb(var(--color-burgundy))';

const ACTION = 'send_email';
const TARGET = 'bob@acme.example';
const TAMPERED_TARGET = 'rob@acme.example';
const RESOURCE = 'reports/q3.pdf';

type Signed = {
  core: VouchCore;
  publicB64: string;
  credential: Record<string, unknown> & {
    issuer: string;
    credentialSubject: { intent: { action: string; target: string; resource: string } };
    proof: { cryptosuite: string; proofValue: string };
  };
  verified: boolean;
};

type Tampered = { verified: boolean };

/** The core wants a protocol time; give it the current time to the microsecond. */
function nowIso(): string {
  return new Date().toISOString().replace(/\.(\d{3})Z$/, '.$1000Z');
}

const shorten = (s: string, head: number, tail = 6) => (s.length > head + tail + 1 ? `${s.slice(0, head)}…${s.slice(-tail)}` : s);

function Verdict({ ok, text }: { ok: boolean; text: string }) {
  const color = ok ? ALLOW : DENY;
  return (
    <div className="flex items-center gap-3 mt-4" role="status">
      <span
        className="font-mono uppercase text-[0.68rem] tracking-[0.14em] border px-2 py-1 whitespace-nowrap"
        style={{ color, borderColor: color }}
      >
        {ok ? '✓ Verified' : '✕ Rejected'}
      </span>
      <span className="text-ink-soft text-[0.9rem] leading-snug">{text}</span>
    </div>
  );
}

export default function SignFirstAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [signed, setSigned] = useState<Signed | null>(null);
  const [tampered, setTampered] = useState<Tampered | null>(null);

  async function sign() {
    setBusy(true);
    setError('');
    setTampered(null);
    try {
      const core = await loadVouchCore();
      const kp = JSON.parse(core.generateEd25519()) as { seed_b64: string; public_b64: string; did_key: string };
      const verificationMethod = `${kp.did_key}#${kp.did_key.slice('did:key:'.length)}`;
      const credentialJson = core.issueCredential(
        JSON.stringify({
          issuer: kp.did_key,
          intent: { action: ACTION, target: TARGET, resource: RESOURCE },
          now: nowIso(),
          validSeconds: 300,
          verificationMethod,
          ed25519Seed: kp.seed_b64,
        }),
      );
      const verified = core.verifyProof(credentialJson, kp.public_b64);
      setSigned({ core, publicB64: kp.public_b64, credential: JSON.parse(credentialJson), verified });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  function tamper() {
    if (!signed) return;
    try {
      const copy = JSON.parse(JSON.stringify(signed.credential));
      copy.credentialSubject.intent.target = TAMPERED_TARGET;
      setTampered({ verified: signed.core.verifyProof(JSON.stringify(copy), signed.publicB64) });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  const intent = signed?.credential.credentialSubject.intent;

  return (
    <div className="border border-rule bg-parchment-warm p-6 md:p-7">
      <div className="eyebrow mb-3">Try it now</div>
      <h2 className="font-serif font-semibold text-ink text-[1.35rem] tracking-tight mb-2">
        Sign your first agent action.
      </h2>
      <p className="text-ink-soft text-[0.95rem] leading-relaxed mb-5">
        An agent wants to email a report. Sign that action, then change one letter and check it again.
      </p>

      <div className="font-mono text-[0.78rem] leading-relaxed border border-rule bg-parchment px-4 py-3 mb-5 break-all">
        <div>
          <span className="text-ink-faint">action </span>
          <span className="text-ink">{ACTION}</span>
        </div>
        <div>
          <span className="text-ink-faint">to&nbsp;&nbsp;&nbsp;&nbsp; </span>
          {tampered ? (
            <span className="text-ink">
              <mark className="bg-burgundy/20 text-burgundy px-0.5">r</mark>
              {TAMPERED_TARGET.slice(1)}
            </span>
          ) : (
            <span className="text-ink">{intent?.target ?? TARGET}</span>
          )}
        </div>
        <div>
          <span className="text-ink-faint">file&nbsp;&nbsp; </span>
          <span className="text-ink">{RESOURCE}</span>
        </div>
        {signed && (
          <>
            <div className="mt-2 pt-2 border-t border-rule-light">
              <span className="text-ink-faint">signer </span>
              <span className="text-ink-soft">{shorten(signed.credential.issuer, 22)}</span>
            </div>
            <div>
              <span className="text-ink-faint">proof&nbsp; </span>
              <span className="text-ink-soft">
                {signed.credential.proof.cryptosuite} · {shorten(signed.credential.proof.proofValue, 18)}
              </span>
            </div>
          </>
        )}
      </div>

      <div className="flex flex-wrap gap-3">
        {!signed ? (
          <button type="button" onClick={sign} disabled={busy} className="btn-primary disabled:opacity-60">
            {busy ? 'Signing…' : 'Sign your first agent action'}
          </button>
        ) : !tampered ? (
          <button type="button" onClick={tamper} className="btn-primary">
            Change one letter
          </button>
        ) : (
          <button type="button" onClick={sign} disabled={busy} className="btn-secondary disabled:opacity-60">
            {busy ? 'Signing…' : 'Start over'}
          </button>
        )}
      </div>

      {signed && !tampered && (
        <Verdict
          ok={signed.verified}
          text={signed.verified ? 'The signature checks out for this exact text.' : 'The core could not verify this credential.'}
        />
      )}
      {tampered && (
        <Verdict
          ok={tampered.verified}
          text={
            tampered.verified
              ? 'The changed text still verified.'
              : 'One letter changed, so the same signature no longer matches.'
          }
        />
      )}
      {signed && (
        <details className="mt-4">
          <summary className="cursor-pointer font-mono uppercase text-[0.65rem] tracking-[0.14em] text-ink-soft hover:text-burgundy">
            See the signed credential
          </summary>
          <pre className="mt-3 text-[0.7rem] max-h-64 overflow-auto whitespace-pre-wrap break-all">
            {highlight(JSON.stringify(signed.credential, null, 2), 'json')}
          </pre>
        </details>
      )}
      {error && (
        <p className="mt-4 text-[0.9rem] text-burgundy">The demo could not run here: {error}</p>
      )}

      <p className="mt-5 text-ink-faint text-[0.8rem] leading-relaxed">
        Real signatures from the Vouch Protocol core, run in your browser. The keys are throwaway and never leave this page.
      </p>
    </div>
  );
}
