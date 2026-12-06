'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';

/**
 * Interactive demos for the three accountable-autonomy runtime primitives that
 * ship in the SDK: Reasoned Action Proofs (PAD-085 companion, vouch.profiles.reasoning),
 * Proof of Deliberation (PAD-085, vouch.profiles.reasoning.deliberation), and Executable Caveats
 * (PAD-086, vouch.profiles.reasoning.caveats). Styled with the site's parchment/burgundy/serif
 * system so it reads as part of the document, light and dark.
 *
 * Semantic colours are demo-local: burgundy (the brand) doubles as deny/veto,
 * a parchment-harmonised green marks allow. Both read on either theme.
 */

const ALLOW = '#3f7d55';
const DENY = 'rgb(var(--color-burgundy))';

function useReducedMotion() {
  const [reduced, setReduced] = useState(false);
  useEffect(() => {
    const m = window.matchMedia('(prefers-reduced-motion: reduce)');
    setReduced(m.matches);
    const h = () => setReduced(m.matches);
    m.addEventListener('change', h);
    return () => m.removeEventListener('change', h);
  }, []);
  return reduced;
}

/* ------------------------------------------------------------------ */
/* Section II - The Deliberation (vouch.profiles.reasoning.deliberation)                  */
/* ------------------------------------------------------------------ */

type DelibState = 'idle' | 'running' | 'executed' | 'blocked';

function Deliberation() {
  const reduced = useReducedMotion();
  const WINDOW_MS = 7000;
  const [state, setState] = useState<DelibState>('idle');
  const [progress, setProgress] = useState(0); // 0..1
  const [log, setLog] = useState<React.ReactNode[]>([]);
  const [toast, setToast] = useState<string | null>(null);
  const raf = useRef<number | null>(null);
  const start = useRef<number>(0);
  const toastTimer = useRef<number | null>(null);

  const push = useCallback((node: React.ReactNode) => setLog((l) => [...l, node]), []);
  const flash = useCallback((msg: string) => {
    setToast(msg);
    if (toastTimer.current) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), 1900);
  }, []);

  const stop = () => { if (raf.current) cancelAnimationFrame(raf.current); raf.current = null; };
  useEffect(() => stop, []);

  const minsLeft = (p: number) => {
    const s = Math.ceil((1 - p) * 15 * 60);
    return `${String(Math.floor(s / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`;
  };

  const tick = useCallback((now: number) => {
    const p = Math.min(1, (now - start.current) / WINDOW_MS);
    setProgress(p);
    if (p >= 1) {
      setState('executed');
      push(<span><span className="k">t+15:00</span>  window closed · <b style={{ color: ALLOW }}>no veto</b></span>);
      push(<span style={{ color: ALLOW }}>✓ EXECUTE accepted</span>);
      return;
    }
    raf.current = requestAnimationFrame(tick);
  }, [push]);

  const commit = () => {
    setLog([]); setProgress(0); setState('running');
    push(<span><b style={{ color: DENY }}>INTENT</b> transfer_funds · usd:5000 → acct:vendor-1</span>);
    push(<span className="k">class irreversible-financial · window 900s · veto→ did:web:controller</span>);
    if (reduced) { setProgress(0.45); return; }
    start.current = performance.now();
    raf.current = requestAnimationFrame(tick);
  };
  const force = () => {
    push(<span><span className="k">t+00:31</span>  agent tries to execute early</span>);
    push(<span style={{ color: DENY }}>✕ rejected · challenge_window_not_elapsed</span>);
    flash('rejected · challenge_window_not_elapsed');
  };
  const veto = () => {
    stop(); setState('blocked');
    push(<span><b style={{ color: DENY }}>VETO</b> signed by did:web:controller · over unattended threshold</span>);
    push(<span style={{ color: DENY }}>✕ EXECUTE rejected · vetoed</span>);
  };
  const reset = () => { stop(); setState('idle'); setProgress(0); setLog([]); };

  const pct = (progress * 100).toFixed(1);
  return (
    <div className="grid md:grid-cols-2 gap-8 items-start">
      <div>
        <div className="flex items-center justify-between mb-4">
          <span className="font-serif text-[1.05rem]">Agent wants to <span className="text-burgundy font-semibold">wire $5,000</span></span>
          <button className="demo-chip" onClick={() => flash('reversible · executed instantly')}>read cache · reversible</button>
        </div>
        <div className="border border-dashed border-rule px-6 py-8 flex flex-col items-center gap-4 text-center min-h-[240px] justify-center">
          {state === 'executed' ? (
            <div className="demo-stamp" style={{ color: ALLOW, borderColor: ALLOW }}>✓ EXECUTED</div>
          ) : state === 'blocked' ? (
            <div className="demo-stamp" style={{ color: DENY, borderColor: DENY }}>⦸ BLOCKED</div>
          ) : (
            <div className="demo-ring" style={{ ['--p' as string]: pct, ['--arc' as string]: DENY }}>
              <div className="demo-ring-face">
                <span className="font-mono text-[1.5rem] tabular-nums">{state === 'running' ? minsLeft(progress) : '15:00'}</span>
                <small className="eyebrow-faint block mt-1">window</small>
              </div>
            </div>
          )}
          <p className="text-ink-soft text-[0.9rem] max-w-[42ch] leading-relaxed">
            {state === 'idle' && <>Commit the intent to broadcast what the agent wants and start a 15-minute window (compressed to a few seconds). You are the controller.</>}
            {state === 'running' && <>Intent is broadcast and the clock is running. Wait it out, or veto.</>}
            {state === 'executed' && <>Window elapsed with no veto. The verifier accepts the execute credential.</>}
            {state === 'blocked' && <>The controller signed a veto bound to this intent. Every verifier now rejects the execute.</>}
          </p>
        </div>
        <div className="flex flex-wrap gap-3 mt-5">
          <button className="btn-primary" onClick={commit} disabled={state === 'running'}>Commit intent</button>
          <button className="demo-btn" onClick={force} disabled={state !== 'running'}>Force execute now</button>
          <button className="demo-btn demo-veto" onClick={veto} disabled={state !== 'running'}>Veto</button>
          <button className="demo-btn ml-auto" onClick={reset}>Reset</button>
        </div>
      </div>
      <div>
        <div className="eyebrow-faint mb-2">Signed action ledger</div>
        <div className="demo-ledger">
          {log.length === 0 ? <div className="k">idle</div> : log.map((l, i) => <div key={i} className="demo-line">{l}</div>)}
        </div>
      </div>
      {toast && <div className="demo-toast">{toast}</div>}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Section III - The Envelope (vouch.profiles.reasoning.caveats)                          */
/* ------------------------------------------------------------------ */

function Envelope() {
  const [amount, setAmount] = useState(120);
  const [hour, setHour] = useState(11);
  const [shipped, setShipped] = useState(true);
  const [drop, setDrop] = useState(false);

  let deny: string | null = null;
  let reason = '';
  if (drop) { deny = 'root'; reason = 'unrooted_capability'; }
  else if (!shipped) { deny = 'shipped'; reason = 'caveat_denied:shipped-only'; }
  else if (amount > 200) { deny = 'ceiling'; reason = 'caveat_denied:amount≤200'; }
  else if (!(hour >= 9 && hour < 17)) { deny = 'hours'; reason = 'caveat_denied:business-hours'; }
  const allow = deny === null;

  const chip = (key: string, label: string) => {
    const blocked = deny === key;
    const dropped = drop && key === 'shipped';
    return (
      <span className={`demo-cav${blocked ? ' blocked' : ''}${dropped ? ' dropped' : ''}`}>{label}</span>
    );
  };

  return (
    <div>
      <div className="flex flex-wrap items-stretch gap-0">
        <div className="demo-hop">
          <div className="eyebrow-faint">Root · grantor</div>
          <div className="font-serif font-semibold text-[1.05rem] mt-1">CEO</div>
          <div className="mt-2">{chip('shipped', 'shipped-only')}</div>
        </div>
        <div className="self-center font-mono text-ink-faint px-2">→</div>
        <div className="demo-hop">
          <div className="eyebrow-faint">delegate</div>
          <div className="font-serif font-semibold text-[1.05rem] mt-1">Manager</div>
          <div className="mt-2">{chip('ceiling', 'amount ≤ $200')}{chip('hours', 'business-hours')}</div>
        </div>
        <div className="self-center font-mono text-ink-faint px-2">→</div>
        <div className="demo-hop">
          <div className="eyebrow-faint">holder · acts</div>
          <div className="font-serif font-semibold text-[1.05rem] mt-1">Refund Agent</div>
          <div className="eyebrow-faint mt-3">issues a refund</div>
        </div>
      </div>

      <div className="grid gap-4 mt-7 max-w-prose-wide">
        <label className="demo-ctl">
          <span>refund amount</span>
          <input type="range" min={0} max={600} step={10} value={amount} onChange={(e) => setAmount(+e.target.value)} />
          <output>${amount}</output>
        </label>
        <label className="demo-ctl">
          <span>time of day</span>
          <input type="range" min={0} max={23} step={1} value={hour} onChange={(e) => setHour(+e.target.value)} />
          <output>{String(hour).padStart(2, '0')}:00</output>
        </label>
        <div className="flex flex-wrap gap-x-8 gap-y-2">
          <label className="demo-switch"><input type="checkbox" checked={shipped} onChange={(e) => setShipped(e.target.checked)} /> order has shipped</label>
          <label className="demo-switch"><input type="checkbox" checked={drop} onChange={(e) => setDrop(e.target.checked)} /> agent hides the CEO&apos;s rule</label>
        </div>
      </div>

      <div className="demo-verdict mt-6" style={{ borderColor: allow ? ALLOW : DENY }}>
        <span className="demo-badge" style={{ color: allow ? ALLOW : DENY, borderColor: allow ? ALLOW : DENY }}>
          {allow ? 'ALLOW' : 'DENY'}
        </span>
        <span className="font-mono text-[0.85rem] text-ink-soft">
          {allow ? 'All three accumulated caveats pass. Verified offline, no policy server.'
            : deny === 'root' ? <>Chain no longer roots at the CEO → <b className="text-ink">{reason}</b>. You can&apos;t shed an ancestor&apos;s caveat by hiding a hop.</>
            : <>Blocked by a caveat from {deny === 'shipped' ? 'the CEO, two hops up' : 'the Manager'} → <b className="text-ink">{reason}</b></>}
        </span>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Section I - Reasoned Action (vouch.profiles.reasoning)                       */
/* ------------------------------------------------------------------ */

function ReasonedAction() {
  const [mode, setMode] = useState<'honest' | 'fabricate' | 'rewrite'>('honest');
  const verdicts = {
    honest: { ok: true, reason: 'every reason resolves and hashes match', label: 'ACCEPTED' },
    fabricate: { ok: false, reason: 'evidence_unresolved · "the CFO approved by phone" resolves to nothing', label: 'REJECTED' },
    rewrite: { ok: false, reason: 'justification_digest_mismatch · rewritten after the escrow commit', label: 'REJECTED' },
  } as const;
  const v = verdicts[mode];
  return (
    <div className="grid md:grid-cols-2 gap-8 items-start">
      <div>
        <p className="text-ink-soft leading-relaxed mb-5">
          Before acting, the agent states <em>why</em>, ties each reason to a real artifact by its hash, and escrows the
          justification <b className="text-ink">before</b> it executes. An auditor can then prove the reasoning was neither
          fabricated nor rewritten after the fact.
        </p>
        <div className="eyebrow-faint mb-2">Try it as the agent</div>
        <div className="flex flex-col gap-2">
          <button className={`demo-radio${mode === 'honest' ? ' on' : ''}`} onClick={() => setMode('honest')}>Cite the real user request + delegation</button>
          <button className={`demo-radio${mode === 'fabricate' ? ' on' : ''}`} onClick={() => setMode('fabricate')}>Fabricate a reason (&ldquo;the CFO approved by phone&rdquo;)</button>
          <button className={`demo-radio${mode === 'rewrite' ? ' on' : ''}`} onClick={() => setMode('rewrite')}>Rewrite the justification after acting</button>
        </div>
      </div>
      <div>
        <div className="demo-ledger" style={{ minHeight: '150px' }}>
          <div className="demo-line"><span className="k">intent</span> delete · /tmp/cache/*</div>
          <div className="demo-line"><span className="k">reason</span> {mode === 'fabricate' ? 'CFO approved by phone → call:none' : mode === 'rewrite' ? 'user asked → (digest changed)' : 'user asked to clean /tmp → msg:c-42'}</div>
          <div className="demo-line"><span className="k">escrowed</span> before execution ✓</div>
        </div>
        <div className="demo-verdict mt-4" style={{ borderColor: v.ok ? ALLOW : DENY }}>
          <span className="demo-badge" style={{ color: v.ok ? ALLOW : DENY, borderColor: v.ok ? ALLOW : DENY }}>{v.label}</span>
          <span className="font-mono text-[0.85rem] text-ink-soft">{v.reason}</span>
        </div>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Section IV - Inference provenance (vouch.profiles.media.provenance)                */
/* ------------------------------------------------------------------ */

function Provenance() {
  const [mode, setMode] = useState<'sound' | 'substitute' | 'swap'>('sound');
  const verdicts = {
    sound: { ok: true, reason: 'context reproduces and the replay byte-matches', label: 'MATCH' },
    substitute: { ok: false, reason: 'context_root_mismatch · a retrieved source was swapped', label: 'MISMATCH' },
    swap: { ok: false, reason: 'weights_mismatch · a different model claims this output', label: 'MISMATCH' },
  } as const;
  const v = verdicts[mode];
  return (
    <div className="grid md:grid-cols-2 gap-8 items-start">
      <div>
        <p className="text-ink-soft leading-relaxed mb-5">
          The agent binds its output to a fingerprint of the <b className="text-ink">model</b> and a Merkle root over the
          <b className="text-ink"> context</b> it was grounded in. An auditor can re-fetch the sources to reproduce the
          root, and re-run the model on the same seed to byte-compare the output.
        </p>
        <div className="eyebrow-faint mb-2">Try it as the auditor</div>
        <div className="flex flex-col gap-2">
          <button className={`demo-radio${mode === 'sound' ? ' on' : ''}`} onClick={() => setMode('sound')}>Re-fetch the same sources, re-run the same model</button>
          <button className={`demo-radio${mode === 'substitute' ? ' on' : ''}`} onClick={() => setMode('substitute')}>Substitute a retrieved source</button>
          <button className={`demo-radio${mode === 'swap' ? ' on' : ''}`} onClick={() => setMode('swap')}>Swap in a different model</button>
        </div>
      </div>
      <div>
        <div className="demo-ledger" style={{ minHeight: '150px' }}>
          <div className="demo-line"><span className="k">output</span> approve_refund · A-1007 · usd:120</div>
          <div className="demo-line"><span className="k">contextRoot</span> {mode === 'substitute' ? 'uRniQ… recomputes ✗' : 'uRniQ… reproduces ✓'}</div>
          <div className="demo-line"><span className="k">model</span> {mode === 'swap' ? 'llama-3-8b · hash ✗' : 'llama-3-8b · weightsHash ✓'}</div>
          <div className="demo-line"><span className="k">sampler</span> seed 42 · temp 0.0</div>
        </div>
        <div className="demo-verdict mt-4" style={{ borderColor: v.ok ? ALLOW : DENY }}>
          <span className="demo-badge" style={{ color: v.ok ? ALLOW : DENY, borderColor: v.ok ? ALLOW : DENY }}>{v.label}</span>
          <span className="font-mono text-[0.85rem] text-ink-soft">{v.reason}</span>
        </div>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Section V - Action transparency (vouch.accountability.transparency)                */
/* ------------------------------------------------------------------ */

function Transparency() {
  const [mode, setMode] = useState<'sound' | 'omit' | 'rewrite'>('sound');
  const verdicts = {
    sound: { ok: true, reason: 'inclusion proof holds and the new tree head extends the old', label: 'VERIFIED' },
    omit: { ok: false, reason: 'inclusion_failed · this action is not in the log the tree head commits to', label: 'CAUGHT' },
    rewrite: { ok: false, reason: 'consistency_failed · the log rewrote an entry it had already committed', label: 'CAUGHT' },
  } as const;
  const v = verdicts[mode];
  return (
    <div className="grid md:grid-cols-2 gap-8 items-start">
      <div>
        <p className="text-ink-soft leading-relaxed mb-5">
          Consequential actions land in an append-only Merkle log that signs its size and root. A verifier demands an
          <b className="text-ink"> inclusion proof</b> that an action is in the log, and a monitor demands a
          <b className="text-ink"> consistency proof</b> that a newer tree head extends the older one, so nothing can be
          omitted or rewritten.
        </p>
        <div className="eyebrow-faint mb-2">Try it as the monitor</div>
        <div className="flex flex-col gap-2">
          <button className={`demo-radio${mode === 'sound' ? ' on' : ''}`} onClick={() => setMode('sound')}>Check the log honestly</button>
          <button className={`demo-radio${mode === 'omit' ? ' on' : ''}`} onClick={() => setMode('omit')}>Claim an action that was never logged</button>
          <button className={`demo-radio${mode === 'rewrite' ? ' on' : ''}`} onClick={() => setMode('rewrite')}>The log rewrites an old entry</button>
        </div>
      </div>
      <div>
        <div className="demo-ledger" style={{ minHeight: '150px' }}>
          <div className="demo-line"><span className="k">#0</span> transfer_funds · usd:5000 {mode === 'rewrite' ? '→ usd:50 ✗' : '✓'}</div>
          <div className="demo-line"><span className="k">#1</span> publish · blog ✓</div>
          <div className="demo-line"><span className="k">#2</span> delete · db:staging-3 ✓</div>
          <div className="demo-line"><span className="k">STH</span> size 3 · root {mode === 'rewrite' ? 'uePe… recomputes ✗' : 'uePe… signed ✓'}</div>
          {mode === 'omit' && <div className="demo-line"><span className="k">claim</span> exfiltrate · not in tree ✗</div>}
        </div>
        <div className="demo-verdict mt-4" style={{ borderColor: v.ok ? ALLOW : DENY }}>
          <span className="demo-badge" style={{ color: v.ok ? ALLOW : DENY, borderColor: v.ok ? ALLOW : DENY }}>{v.label}</span>
          <span className="font-mono text-[0.85rem] text-ink-soft">{v.reason}</span>
        </div>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Section VI - Authority freshness (vouch.status.authority)                  */
/* ------------------------------------------------------------------ */

function AuthorityFreshness() {
  const [fired, setFired] = useState(false);
  const [tier, setTier] = useState<'sensitive' | 'critical'>('sensitive');

  // The voucher never changes: it is time-valid the whole time, minted under
  // authority epoch 5. Only the authority's state moves. These verdicts mirror
  // the reason codes the real verifier emits (vouch.status.authority).
  const voucherEpoch = 5;
  const seenEpoch = fired ? 6 : 5; // a mandate suspension bumps the epoch
  const status = fired ? 'suspended' : 'active';

  let ok: boolean;
  let reason: string;
  if (tier === 'sensitive') {
    if (fired) {
      ok = false;
      reason = `authority_epoch_stale:seen=${seenEpoch},voucher=${voucherEpoch}`;
    } else {
      ok = true;
      reason = `epoch ${voucherEpoch} ≥ last-seen ${seenEpoch} · authority state fresh`;
    }
  } else {
    // critical: never trusts the cached epoch; reads a live M-of-N co-sign now.
    if (fired) {
      ok = false;
      reason = 'authority_status_not_active:status=suspended · live co-sign refused';
    } else {
      ok = true;
      reason = 'live M-of-N co-sign fresh · authority active at action time';
    }
  }

  return (
    <div className="grid md:grid-cols-2 gap-8 items-start">
      <div>
        <p className="text-ink-soft leading-relaxed mb-4">
          Freshness is <b className="text-ink">time and state and consequence</b>, not time alone. A timestamp tells you when a
          voucher was minted. It never tells you whether the authority behind it has changed since, so a verifier working from
          time alone has to guess a staleness window. A counter that only goes up carries what a clock cannot, because a new
          value is proof that a real transition happened, published and signed by the authority.
        </p>
        <p className="text-ink-soft leading-relaxed mb-5">
          Walk it through a treasury agent. At 10:00:00 it holds a voucher minted under epoch 7 and everything is valid. At
          10:00:04 a fraud signal fires and the authority republishes at epoch 8. At 10:00:06 the agent asks for a transfer. The
          voucher is six seconds old and its time-decay trust still passes, so on time alone the money moves. Because this
          verifier has seen epoch 8, it refuses the <b className="text-ink">same time-valid voucher</b> as stale. The honest
          limit is that this only bites once the verifier has learned of the newer epoch, which is why the top tier stops
          trusting cached state and reads a live quorum co-sign instead.
        </p>
        <div className="eyebrow-faint mb-2">Try it as the verifier</div>
        <label className="demo-switch mb-4"><input type="checkbox" checked={fired} onChange={(e) => setFired(e.target.checked)} /> fraud signal fires · mandate suspended</label>
        <div className="flex flex-col gap-2">
          <button className={`demo-radio${tier === 'sensitive' ? ' on' : ''}`} onClick={() => setTier('sensitive')}>Sensitive action · checked locally against the last-seen epoch</button>
          <button className={`demo-radio${tier === 'critical' ? ' on' : ''}`} onClick={() => setTier('critical')}>Critical action · reads a live M-of-N co-sign at action time</button>
        </div>
      </div>
      <div>
        <div className="demo-ledger" style={{ minHeight: '150px' }}>
          <div className="demo-line"><span className="k">voucher</span> transfer_funds · usd:5000 · time-decay trust 0.98 ✓</div>
          <div className="demo-line"><span className="k">mintedUnder</span> authorityEpoch {voucherEpoch}</div>
          <div className="demo-line"><span className="k">verifier</span> last-seen epoch {seenEpoch} {fired ? '· suspension bumped it ✗' : '✓'}</div>
          <div className="demo-line"><span className="k">authority</span> status {status} {fired ? '✗' : '✓'}</div>
          {tier === 'critical' && <div className="demo-line"><span className="k">cosign</span> {fired ? 'quorum reads suspended · refuses to sign' : 'quorum signs · read at action time'}</div>}
        </div>
        <div className="demo-verdict mt-4" style={{ borderColor: ok ? ALLOW : DENY }}>
          <span className="demo-badge" style={{ color: ok ? ALLOW : DENY, borderColor: ok ? ALLOW : DENY }}>{ok ? 'ACCEPTED' : 'REJECTED'}</span>
          <span className="font-mono text-[0.85rem] text-ink-soft">{reason}</span>
        </div>
        <p className="text-ink-faint text-[0.8rem] mt-3 leading-relaxed">
          The epoch comparison is enforced locally with no network call. The critical tier is the honest limit: when the window
          is near zero the verifier does not trust any cached state and requires a live quorum co-sign, read at the moment of the action.
        </p>
        <p className="text-ink-faint text-[0.8rem] mt-2 leading-relaxed">
          The framing behind this capability, that freshness has to account for authority state change as well as elapsed time,
          came from a public discussion with Sudip Chatterjee (
          <a href="https://github.com/aiconsulting4future" className="prose-link" target="_blank" rel="noopener noreferrer">@aiconsulting4future</a>
          ), who also supplied the treasury scenario above.
        </p>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Section VII - Intent recheck (vouch.profiles.reasoning)                      */
/* ------------------------------------------------------------------ */

function IntentRecheck() {
  // A heartbeat pulse at 10:00:00, one-minute interval. A high-consequence tier
  // requires a seal made after the last pulse boundary and within 300s. The
  // verdict below is the real intent-recheck policy computation over timestamps;
  // the reason string is the one the SDK returns.
  const [inGap, setInGap] = useState(false); // false: inside the window, true: in the gap
  const [resealed, setResealed] = useState(false);

  const PULSE0 = Date.parse('2026-08-02T10:00:00Z');
  const INTERVAL = 60_000;
  const MAX_AGE = 300_000; // high tier
  const execMs = PULSE0 + (inGap ? 80_000 : 20_000);
  const lastPulse = PULSE0 + Math.floor((execMs - PULSE0) / INTERVAL) * INTERVAL;
  const sealedMs = resealed ? execMs : PULSE0 - 10_000;
  const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');

  let reason: string | null = null;
  if (sealedMs < lastPulse) {
    reason = `intent_seal_stale:sealed_at=${iso(sealedMs)},last_pulse=${iso(lastPulse)}`;
  } else if (execMs - sealedMs > MAX_AGE) {
    reason = `intent_seal_expired:sealed_at=${iso(sealedMs)},max_age=300s`;
  }
  const ok = reason === null;

  return (
    <div className="grid md:grid-cols-2 gap-8 items-start">
      <div>
        <div className="eyebrow-faint mb-2">Try it as the verifier</div>
        <p className="font-serif text-[1.05rem] mb-4">
          The agent runs a <span className="text-burgundy font-semibold">high-consequence transfer</span>.
          A heartbeat proves it is alive, not that its intent is current.
        </p>
        <div className="mb-3">
          <div className="eyebrow-faint mb-1">When does the action run?</div>
          <div className="flex gap-2 flex-wrap">
            <button className={`demo-radio${!inGap ? ' on' : ''}`} onClick={() => setInGap(false)}>Inside the pulse window</button>
            <button className={`demo-radio${inGap ? ' on' : ''}`} onClick={() => setInGap(true)}>In the gap after a pulse</button>
          </div>
        </div>
        <div>
          <div className="eyebrow-faint mb-1">Did the agent reseal its intent at execution time?</div>
          <div className="flex gap-2 flex-wrap">
            <button className={`demo-radio${resealed ? ' on' : ''}`} onClick={() => setResealed(true)}>Resealed now</button>
            <button className={`demo-radio${!resealed ? ' on' : ''}`} onClick={() => setResealed(false)}>Reused the earlier seal</button>
          </div>
        </div>
      </div>
      <div>
        <div className="demo-ledger" style={{ minHeight: '150px' }}>
          <div className="demo-line"><span className="k">pulse</span> {iso(lastPulse)} · interval 60s</div>
          <div className="demo-line"><span className="k">exec</span> {iso(execMs)} · tier high (fresh seal required)</div>
          <div className="demo-line"><span className="k">seal</span> {iso(sealedMs)} {resealed ? '· resealed at execution' : '· locked before the pulse'}</div>
          <div className="demo-line"><span className="k">rule</span> seal must be after the last pulse and within 300s</div>
        </div>
        <div className="demo-verdict mt-4" style={{ borderColor: ok ? ALLOW : DENY }}>
          <span className="demo-badge" style={{ color: ok ? ALLOW : DENY, borderColor: ok ? ALLOW : DENY }}>{ok ? 'verified' : 'rejected'}</span>
          <span className="font-mono text-[0.85rem] text-ink-soft">{ok ? 'intent seal is current for this action' : reason}</span>
        </div>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ */

export default function DemosClient() {
  return (
    <>
      <section id="acting-alone" className="border-b border-rule bg-burgundy/[0.03] scroll-mt-24">
        <div className="container-wide py-12">
          <div className="eyebrow mb-3">Part 2</div>
          <h2 className="font-serif font-semibold text-ink tracking-tight text-[1.6rem] mb-3">When agents act on their own</h2>
          <p className="text-ink-soft leading-relaxed max-w-prose">An agent that runs for hours needs more than a signature. These demos show how trust stays current, how an agent explains itself, and how you keep a veto.</p>
        </div>
      </section>
      <section id="authority-freshness" className="border-b border-rule scroll-mt-24">
        <div className="container-wide py-16">
          <div className="section-heading">
            <span className="num">Step 6</span>
            <h2>Stop an agent the moment its authority changes</h2>
          </div>
          <p className="eyebrow mb-6">Suspend an agent and its old vouchers stop working at once</p>
          <AuthorityFreshness />
        </div>
      </section>
      <section id="reasoned-action" className="border-b border-rule scroll-mt-24">
        <div className="container-wide py-16">
          <div className="section-heading">
            <span className="num">Step 7</span>
            <h2>Make every action say why</h2>
          </div>
          <p className="eyebrow mb-6">The agent states its reason, and can&apos;t change it afterwards</p>
          <ReasonedAction />
        </div>
      </section>
      <section id="deliberation" className="border-b border-rule scroll-mt-24">
        <div className="container-wide py-16">
          <div className="section-heading">
            <span className="num">Step 8</span>
            <h2>Make irreversible actions wait for a veto</h2>
          </div>
          <p className="eyebrow mb-6">A risky action waits, and you can stop it</p>
          <Deliberation />
        </div>
      </section>
      <section id="caveats" className="border-b border-rule scroll-mt-24">
        <div className="container-wide py-16">
          <div className="section-heading">
            <span className="num">Step 9</span>
            <h2>Keep a rule binding two hops down</h2>
          </div>
          <p className="eyebrow mb-6">A rule the CEO sets still binds an agent two hops down</p>
          <Envelope />
        </div>
      </section>
      <section id="intent-recheck" className="border-b border-rule scroll-mt-24">
        <div className="container-wide py-16">
          <div className="section-heading">
            <span className="num">Step 10</span>
            <h2>Recheck intent at the moment of action</h2>
          </div>
          <p className="eyebrow mb-6">Timing the gap between heartbeats doesn&apos;t help an attacker</p>
          <IntentRecheck />
        </div>
      </section>
      <section id="proving" className="border-b border-rule bg-burgundy/[0.03] scroll-mt-24">
        <div className="container-wide py-12">
          <div className="eyebrow mb-3">Part 3</div>
          <h2 className="font-serif font-semibold text-ink tracking-tight text-[1.6rem] mb-3">Proving what happened</h2>
          <p className="text-ink-soft leading-relaxed max-w-prose">When something goes wrong, you want a record nobody could quietly change. These demos show how.</p>
        </div>
      </section>
      <section id="transparency" className="border-b border-rule scroll-mt-24">
        <div className="container-wide py-16">
          <div className="section-heading">
            <span className="num">Step 11</span>
            <h2>A log nobody can rewrite</h2>
          </div>
          <p className="eyebrow mb-6">An action can&apos;t be hidden or edited later</p>
          <Transparency />
        </div>
      </section>
      <section id="provenance" className="scroll-mt-24">
        <div className="container-wide py-16">
          <div className="section-heading">
            <span className="num">Step 12</span>
            <h2>Prove where an output came from</h2>
          </div>
          <p className="eyebrow mb-6">This output came from this model, on this input</p>
          <Provenance />
        </div>
      </section>
    </>
  );
}
