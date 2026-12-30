'use client';

import React, { useEffect, useState } from 'react';

import styles from './FirstRunDemo.module.css';

/**
 * The first-run journey, step by step, as the terminal walks it: an agent
 * gets an identity (vouch init), signs a payment (vouch sign), and a verifier
 * on another machine checks it (vouch verify), trusts it (vouch trust) and
 * checks it again. Then three ways it goes wrong: an edited amount, a forged
 * signer, and a credential whose time is up.
 *
 * Everything is real. The Vouch Protocol core, compiled to WebAssembly, makes
 * the keys, issues the credential the way `vouch sign` does
 * (issueCredential), and decides every verdict (verifyDecision). A did:key
 * carries its own public key, so the core accepts a good signature from any
 * did:key; the SDKs and the command line then refuse a did:key the verifier
 * never named. That pin rule runs here too, right after the core's decision,
 * with the same words every SDK uses.
 */

const ALLOW = '#3f7d55';
const DENY = 'rgb(var(--color-burgundy))';

/* ------------------------------------------------------------------ */
/* WASM core loader, same approach as the other live-crypto demos.       */
/* ------------------------------------------------------------------ */

type Core = {
  generateEd25519: () => string;
  issueCredential: (requestJson: string) => string;
  attachProof: (credentialJson: string, seedB64: string, verificationMethod: string, created: string) => string;
  verifyDecision: (requestJson: string) => string;
};

type Identity = { seed_b64: string; public_b64: string; multikey: string; did_key: string };

let corePromise: Promise<Core> | null = null;

function loadCore(): Promise<Core> {
  if (!corePromise) {
    corePromise = (async () => {
      const dynamicImport = new Function('u', 'return import(u)') as (u: string) => Promise<Record<string, unknown>>;
      const mod = await dynamicImport('/wasm/vouch_core_wasm.js');
      await (mod.default as () => Promise<unknown>)();
      return mod as unknown as Core;
    })();
  }
  return corePromise;
}

/* ------------------------------------------------------------------ */

// The verifier's allowance for clocks that disagree, the SDK default.
const SKEW_SECONDS = 30;

// The refusal every SDK and the command line give for a did:key the verifier
// never named (REASON_UNPINNED_DID_KEY in vouch/verifier.py and the TypeScript
// SDK).
const REASON_UNPINNED_DID_KEY =
  'the issuer is a did:key that was not pinned or listed: pass its key, or list its DID in the trusted roots';

const INTENT = {
  action: 'pay',
  target: 'billing-api',
  resource: 'invoices/42',
  amount: 50,
  currency: 'USD',
};

const SIGN_COMMAND =
  'vouch sign \'{"action": "pay", "target": "billing-api", "resource": "invoices/42", "amount": 50, "currency": "USD"}\' --json > credential.json';

type Credential = Record<string, unknown> & {
  issuer: string;
  validFrom: string;
  validUntil: string;
  credentialSubject: Record<string, unknown> & { intent: Record<string, unknown> };
  proof: Record<string, unknown> & { proofValue: string; verificationMethod: string };
};

type Verdict = { valid: boolean; reason: string; at: string; intent?: Record<string, unknown> };

const iso = (date: Date) => date.toISOString().replace(/\.\d{3}Z$/, 'Z');
const clockTime = (isoTime: string) => isoTime.slice(11, 19) + ' UTC';
const short = (did: string) => `${did.slice(0, 18)}…${did.slice(-6)}`;

/** A random credential id. Falls back for browsers without crypto.randomUUID. */
function uuid(): string {
  if (typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  const b = crypto.getRandomValues(new Uint8Array(16));
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/**
 * The verifier on the other machine. The core decides the signature, the
 * time window and the trust list; then a did:key nobody named is refused, as
 * `vouch verify` refuses it.
 */
function check(core: Core, credential: unknown, trusted: string[], at: Date): Verdict {
  const now = iso(at);
  const request: Record<string, unknown> = {
    credential,
    now,
    clockSkewSeconds: SKEW_SECONDS,
    checkStatus: false,
  };
  if (trusted.length > 0) request.trustedRoot = trusted;
  try {
    const decision = JSON.parse(core.verifyDecision(JSON.stringify(request))) as {
      valid: boolean;
      reason: string | null;
      passport: { intent?: Record<string, unknown> } | null;
    };
    if (!decision.valid) return { valid: false, reason: decision.reason ?? 'the credential did not verify', at: now };
    const issuer = (credential as { issuer?: unknown }).issuer;
    if (typeof issuer === 'string' && issuer.startsWith('did:key:') && !trusted.includes(issuer)) {
      return { valid: false, reason: REASON_UNPINNED_DID_KEY, at: now };
    }
    return { valid: true, reason: 'the signature matches, the time is inside the window, and the signer is trusted', at: now, intent: decision.passport?.intent };
  } catch (e) {
    return { valid: false, reason: e instanceof Error ? e.message : String(e), at: now };
  }
}

/* ------------------------------------------------------------------ */

function Badge({ verdict }: { verdict: Verdict }) {
  const color = verdict.valid ? ALLOW : DENY;
  return (
    <span className={styles.badge} style={{ color, borderColor: color }}>
      {verdict.valid ? '✓ PASSES' : '✕ REFUSED'}
    </span>
  );
}

function VerdictLine({ verdict }: { verdict: Verdict }) {
  return (
    <div className={styles.verdict} role="status" aria-live="polite">
      <Badge verdict={verdict} />
      <span className={styles.reason}>{verdict.reason}</span>
    </div>
  );
}

function Step({
  n,
  title,
  command,
  done,
  children,
}: {
  n: number;
  title: string;
  command: React.ReactNode;
  done: boolean;
  children: React.ReactNode;
}) {
  return (
    <li className={`${styles.step}${done ? ' ' + styles.stepDone : ''}`}>
      <div className={styles.stepHead}>
        <span className={styles.stepNum}>{n}</span>
        <h3 className={styles.stepTitle}>{title}</h3>
      </div>
      <div className={styles.term}>{command}</div>
      <div className={styles.stepBody}>{children}</div>
    </li>
  );
}

function Prompt({ children, note }: { children: React.ReactNode; note?: string }) {
  return (
    <div className={styles.termLine}>
      {note && <span className={styles.termNote}># {note}</span>}
      <span>
        <span className={styles.termDollar}>$ </span>
        {children}
      </span>
    </div>
  );
}

function FirstRun() {
  const [status, setStatus] = useState<'loading' | 'ready' | 'error'>('loading');
  const [errorMsg, setErrorMsg] = useState('');
  const [core, setCore] = useState<Core | null>(null);

  const [agent, setAgent] = useState<Identity | null>(null);
  const [credential, setCredential] = useState<Credential | null>(null);
  const [untrusted, setUntrusted] = useState<Verdict | null>(null);
  const [trusted, setTrusted] = useState<Verdict | null>(null);
  const [amount, setAmount] = useState('5000');
  const [edited, setEdited] = useState<{ amount: number; verdict: Verdict } | null>(null);
  const [forged, setForged] = useState<{ signer: string; verdict: Verdict } | null>(null);
  const [expired, setExpired] = useState<Verdict | null>(null);
  const [stepError, setStepError] = useState('');

  useEffect(() => {
    let active = true;
    loadCore()
      .then((c) => {
        if (!active) return;
        setCore(c);
        setStatus('ready');
      })
      .catch((e) => {
        if (!active) return;
        setErrorMsg(e instanceof Error ? e.message : String(e));
        setStatus('error');
      });
    return () => {
      active = false;
    };
  }, []);

  const run = (f: () => void) => () => {
    setStepError('');
    try {
      f();
    } catch (e) {
      setStepError(e instanceof Error ? e.message : String(e));
    }
  };

  const reset = () => {
    setAgent(null);
    setCredential(null);
    setUntrusted(null);
    setTrusted(null);
    setEdited(null);
    setForged(null);
    setExpired(null);
    setAmount('5000');
    setStepError('');
  };

  // a. vouch init
  const makeIdentity = run(() => {
    if (!core) return;
    reset();
    setAgent(JSON.parse(core.generateEd25519()) as Identity);
  });

  // b. vouch sign: the core issues the credential the way the command does,
  // valid for its default five minutes.
  const signPayment = run(() => {
    if (!core || !agent) return;
    const now = new Date();
    now.setMilliseconds(0);
    const signed = core.issueCredential(
      JSON.stringify({ issuer: agent.did_key, intent: INTENT, now: iso(now), ed25519Seed: agent.seed_b64 }),
    );
    setCredential(JSON.parse(signed) as Credential);
  });

  // c. vouch verify, on a machine that trusts nobody yet.
  const verifyUntrusted = run(() => {
    if (!core || !credential) return;
    setUntrusted(check(core, credential, [], new Date()));
  });

  // d. vouch trust <did>, then vouch verify again.
  const trustAndVerify = run(() => {
    if (!core || !credential || !agent) return;
    setTrusted(check(core, credential, [agent.did_key], new Date()));
  });

  // e. Change the amount in the signed credential, without the key.
  const editAmount = run(() => {
    if (!core || !credential || !agent) return;
    const parsed = Number(amount);
    const value = Number.isFinite(parsed) ? parsed : 5000;
    const changed = {
      ...credential,
      credentialSubject: {
        ...credential.credentialSubject,
        intent: { ...credential.credentialSubject.intent, amount: value },
      },
    };
    setEdited({ amount: value, verdict: check(core, changed, [agent.did_key], new Date()) });
  });

  // f. Another agent signs the same payment with its own key, and writes the
  // trusted agent's DID in as the signer.
  const forge = run(() => {
    if (!core || !credential || !agent) return;
    const other = JSON.parse(core.generateEd25519()) as Identity;
    const { proof, ...unsigned } = credential;
    const copy = { ...unsigned, id: `urn:uuid:${uuid()}` };
    const signed = core.attachProof(JSON.stringify(copy), other.seed_b64, proof.verificationMethod, iso(new Date()));
    setForged({ signer: other.did_key, verdict: check(core, JSON.parse(signed), [agent.did_key], new Date()) });
  });

  // g. The verifier checks one minute after the credential's end time.
  const runOut = run(() => {
    if (!core || !credential || !agent) return;
    setExpired(check(core, credential, [agent.did_key], new Date(Date.parse(credential.validUntil) + 60000)));
  });

  const ready = status === 'ready' && !!core;
  const did = agent?.did_key ?? '';
  const timeUp = (v: Verdict | null) => !!v && !v.valid && v.reason === 'the credential expired';

  return (
    <div className={styles.demo}>
      {status === 'loading' && <div className={styles.loading}>Loading the WebAssembly core…</div>}
      {status === 'error' && (
        <div className={styles.error}>
          The in-browser core could not load, so nothing was signed or verified. Nothing here is faked.
          <br />
          <span className={styles.mono}>{errorMsg}</span>
        </div>
      )}

      <ol className={styles.steps}>
        <Step n={1} title="An agent gets an identity" command={<Prompt>vouch init</Prompt>} done={!!agent}>
          <button className={styles.button} onClick={makeIdentity} disabled={!ready}>
            {agent ? 'Make a new identity' : 'Make an identity'}
          </button>
          {agent && (
            <>
              <p className={styles.said}>
                Your browser made a key pair. The public half is written into the agent&apos;s name, a{' '}
                <code className={styles.code}>did:key</code>.
              </p>
              <div className={styles.card}>
                <div className={styles.cardLabel}>The agent</div>
                <div className={styles.mono}>{did}</div>
              </div>
            </>
          )}
        </Step>

        <Step
          n={2}
          title="It signs a payment"
          command={<Prompt>{SIGN_COMMAND}</Prompt>}
          done={!!credential}
        >
          <button className={styles.button} onClick={signPayment} disabled={!ready || !agent || !!credential}>
            Sign the payment
          </button>
          {credential && (
            <>
              <p className={styles.said}>
                The agent signed a credential that says it will pay invoice 42 for 50 USD. It lasts five minutes, the{' '}
                <code className={styles.code}>vouch sign</code> default.
              </p>
              <div className={styles.card}>
                <div className={styles.cardLabel}>credential.json</div>
                <div className={styles.mono}>
                  issuer: {short(credential.issuer)}
                  <br />
                  intent: {JSON.stringify(credential.credentialSubject.intent)}
                  <br />
                  valid {clockTime(credential.validFrom)} to {clockTime(credential.validUntil)}
                  <br />
                  proof: {credential.proof.proofValue.slice(0, 28)}…
                </div>
              </div>
            </>
          )}
        </Step>

        <Step
          n={3}
          title="A verifier on another machine checks it"
          command={<Prompt note="on the verifier's machine">vouch verify credential.json</Prompt>}
          done={!!untrusted}
        >
          <button className={styles.button} onClick={verifyUntrusted} disabled={!ready || !credential || !!untrusted}>
            Check it
          </button>
          {untrusted && (
            <>
              <p className={styles.said}>
                {untrusted.reason === REASON_UNPINNED_DID_KEY
                  ? 'The signature is fine, but anyone can make a did:key, and this verifier has never been told to trust this one. So it says no.'
                  : 'The verifier said no.'}
              </p>
              <VerdictLine verdict={untrusted} />
            </>
          )}
        </Step>

        <Step
          n={4}
          title="The verifier trusts the agent by name"
          command={
            <>
              <Prompt>vouch trust {did || '<the DID vouch init printed>'}</Prompt>
              <Prompt>vouch verify credential.json</Prompt>
            </>
          }
          done={!!trusted}
        >
          <button className={styles.button} onClick={trustAndVerify} disabled={!ready || !untrusted || !!trusted}>
            Trust it and check again
          </button>
          {trusted && (
            <>
              <p className={styles.said}>
                {trusted.valid
                  ? 'The verifier added the agent to its trust list. The same credential, unchanged, now passes.'
                  : timeUp(trusted)
                    ? 'Five minutes have passed since it was signed, so it ran out on its own. Start over to sign a fresh one.'
                    : 'The verifier said no.'}
              </p>
              <VerdictLine verdict={trusted} />
              {trusted.intent && (
                <div className={styles.card}>
                  <div className={styles.cardLabel}>What the verifier accepted</div>
                  <div className={styles.mono}>{JSON.stringify(trusted.intent)}</div>
                </div>
              )}
            </>
          )}
        </Step>

        <Step
          n={5}
          title="Someone changes the amount"
          command={
            <>
              <Prompt>
                sed -i &apos;s/&quot;amount&quot;:50/&quot;amount&quot;:{edited ? edited.amount : amount || '5000'}/&apos; credential.json
              </Prompt>
              <Prompt>vouch verify credential.json</Prompt>
            </>
          }
          done={!!edited}
        >
          <div className={styles.row}>
            <label className={styles.label} htmlFor="first-run-amount">
              Change 50 to
            </label>
            <input
              id="first-run-amount"
              className={styles.input}
              type="number"
              inputMode="numeric"
              value={amount}
              onChange={(e) => setAmount(e.target.value)}
              disabled={!ready || !trusted || !!edited}
            />
            <button className={styles.button} onClick={editAmount} disabled={!ready || !trusted || !!edited}>
              Change it and check
            </button>
          </div>
          {edited && (
            <>
              <p className={styles.said}>
                {edited.verdict.valid
                  ? 'The amount did not change, so the signature still matches.'
                  : edited.verdict.reason === 'the signature does not verify'
                    ? `The credential now says ${edited.amount} USD, but the signature was made over 50. It no longer matches.`
                    : timeUp(edited.verdict)
                      ? 'Five minutes have passed since it was signed, so it ran out on its own. Start over to sign a fresh one.'
                      : 'The verifier said no.'}
              </p>
              <VerdictLine verdict={edited.verdict} />
            </>
          )}
        </Step>

        <Step
          n={6}
          title="Another agent pretends to be this one"
          command={
            <Prompt note="forged.json: signed with another key, your agent's DID written in">
              vouch verify forged.json
            </Prompt>
          }
          done={!!forged}
        >
          <button className={styles.button} onClick={forge} disabled={!ready || !edited || !!forged}>
            Forge it and check
          </button>
          {forged && (
            <>
              <p className={styles.said}>
                {forged.verdict.reason === 'the signature does not verify'
                  ? 'A second agent signed the same payment with its own key and wrote your agent in as the signer. The signature does not match your agent’s key.'
                  : timeUp(forged.verdict)
                    ? 'Five minutes have passed since it was signed, so it ran out on its own. Start over to sign a fresh one.'
                    : 'The verifier gave its answer below.'}
              </p>
              <div className={styles.card}>
                <div className={styles.cardLabel}>forged.json</div>
                <div className={styles.mono}>
                  says it is from: {short(did)}
                  <br />
                  really signed by: {short(forged.signer)}
                </div>
              </div>
              <VerdictLine verdict={forged.verdict} />
            </>
          )}
        </Step>

        <Step
          n={7}
          title="The credential runs out"
          command={<Prompt note="five minutes later">vouch verify credential.json</Prompt>}
          done={!!expired}
        >
          <button className={styles.button} onClick={runOut} disabled={!ready || !forged || !!expired}>
            Check it after it ends
          </button>
          {expired && (
            <>
              <p className={styles.said}>
                Rather than make you wait five minutes, the verifier&apos;s clock is set to{' '}
                {clockTime(expired.at)}, one minute after the credential ends.
              </p>
              <VerdictLine verdict={expired} />
            </>
          )}
        </Step>
      </ol>

      {stepError && (
        <div className={styles.error}>
          That step failed in your browser, so nothing was signed or verified for it.
          <br />
          <span className={styles.mono}>{stepError}</span>
        </div>
      )}

      {agent && (
        <button className={styles.ghost} onClick={reset} disabled={!ready}>
          Start over
        </button>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ */

export default function FirstRunDemo() {
  return (
    <section id="first-run" className="scroll-mt-24">
      <div className="container-wide py-16">
        <div className="section-heading">
          <span className="num">§ I</span>
          <h2>Sign it, check it, try to break it</h2>
        </div>
        <p className="eyebrow mb-6">Seven steps, one button each · vouch init, sign, verify, trust</p>
        <FirstRun />
      </div>
    </section>
  );
}
