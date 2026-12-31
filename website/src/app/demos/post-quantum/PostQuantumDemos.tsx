'use client';

import React, { useState } from 'react';

import CoreStatus from '../_shared/CoreStatus';
import styles from '../_shared/demo.module.css';
import local from './PostQuantumDemos.module.css';
import { iso, newIdentity, short, useCore, type Core, type Json } from '../_shared/wasm';

/**
 * One credential, signed three ways by the Vouch Protocol core in the browser:
 * Ed25519 alone, Ed25519 with ML-DSA-44, and Ed25519 with SLH-DSA. Then each
 * one is checked, changed by one byte, and (for the second) stripped.
 */

type Kind = 'ed' | 'ml' | 'slh';

const NAMES: Record<string, string> = {
  'eddsa-jcs-2022': 'Ed25519',
  'mldsa44-jcs-2024': 'ML-DSA-44',
  'mldsa65-jcs-2024': 'ML-DSA-65',
  'slhdsa128-jcs-2024': 'SLH-DSA',
};

const TITLES: Record<Kind, string> = {
  ed: 'The usual signature',
  ml: 'The two-proof credential',
  slh: 'The SLH-DSA credential',
};

type Keys = {
  did: string;
  seed: string;
  ed: string;
  ml: { secret_b64: string; public_b64: string };
  slh: { secretKey: string; publicKey: string };
  /** The fields every signing below shares, so all three sign one credential. */
  request: Record<string, unknown>;
};

type Signed = { credential: Json; millis: number };

type Check = { valid: boolean; said: string };

/** How many bytes a proofValue holds: "z" is base58, "u" is base64url. */
function signatureBytes(proofValue: string): number {
  const body = proofValue.slice(1);
  if (proofValue.startsWith('u')) return Math.floor((body.length * 3) / 4);
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  const bytes: number[] = [];
  for (const char of body) {
    let carry = alphabet.indexOf(char);
    for (let i = 0; i < bytes.length; i += 1) {
      carry += bytes[i] * 58;
      bytes[i] = carry % 256;
      carry = Math.floor(carry / 256);
    }
    while (carry > 0) {
      bytes.push(carry % 256);
      carry = Math.floor(carry / 256);
    }
  }
  return bytes.length + (body.length - body.replace(/^1+/, '').length);
}

const proofsOf = (credential: Json): Json[] => [credential.proof].flat();
const sizeOf = (credential: Json) => new TextEncoder().encode(JSON.stringify(credential)).length;
const num = (n: number) => n.toLocaleString('en-US');

/** Ask the core's verifier. A post-quantum key handed over means that proof is required. */
function check(core: Core, keys: Keys, kind: Kind, credential: Json): Check {
  try {
    const verdict = JSON.parse(
      core.verifyWithKeys(
        JSON.stringify(credential),
        keys.ed,
        kind === 'ml' ? keys.ml.public_b64 : null,
        iso(new Date()),
        30,
        '[]',
        false,
        kind === 'slh' ? keys.slh.publicKey : null,
      ),
    );
    return { valid: verdict.valid, said: `proofValid: ${verdict.proofValid}, valid: ${verdict.valid}` };
  } catch (e) {
    return { valid: false, said: e instanceof Error ? e.message : String(e) };
  }
}

function Proofs({ signed }: { signed: Signed }) {
  return (
    <>
      {proofsOf(signed.credential).map((proof, i) => (
        <div key={proof.cryptosuite} className={styles.card}>
          <div className={styles.label}>
            Proof {i + 1} · {NAMES[proof.cryptosuite] ?? proof.cryptosuite}
          </div>
          <div className={styles.mono}>
            {`cryptosuite: ${proof.cryptosuite}\nproofValue: ${short(proof.proofValue)}\nsignature size: ${num(signatureBytes(proof.proofValue))} bytes`}
          </div>
        </div>
      ))}
      <p className={styles.said}>Whole signed credential: {num(sizeOf(signed.credential))} bytes.</p>
    </>
  );
}

function Verdicts({ rows }: { rows: { title: string; result: Check }[] }) {
  return (
    <>
      {rows.map(({ title, result }) => (
        <div key={title} className={styles.card}>
          <div className={styles.label}>{title}</div>
          <span className={`${styles.badge} ${result.valid ? styles.allow : styles.deny}`}>
            {result.valid ? '✓ accepted' : '✕ refused'}
          </span>
          <div className={styles.mono}>{result.said}</div>
        </div>
      ))}
    </>
  );
}

function Step({ id, num: n, title, children }: { id: string; num: string; title: string; children: React.ReactNode }) {
  return (
    <section id={id} className="border-b border-rule scroll-mt-24">
      <div className="container-wide py-14">
        <div className="section-heading">
          <span className="num">§ {n}</span>
          <h2>{title}</h2>
        </div>
        <div className={styles.demo}>{children}</div>
      </div>
    </section>
  );
}

export default function PostQuantumDemos() {
  const state = useCore([
    'generateEd25519',
    'generateMldsa',
    'generateSlhdsa128',
    'issueCredential',
    'verifyWithKeys',
  ]);
  const { core } = state;
  const [keys, setKeys] = useState<Keys | null>(null);
  const [signed, setSigned] = useState<Partial<Record<Kind, Signed>>>({});
  const [busy, setBusy] = useState(false);
  const [mode, setMode] = useState<'none' | 'check' | 'tamper'>('none');
  const [stripped, setStripped] = useState(false);
  const [error, setError] = useState('');

  const sign = (kind: Kind, k: Keys): Signed => {
    const extra =
      kind === 'ml'
        ? { postQuantum: true, mldsaSecretKey: k.ml.secret_b64, mldsaPublicKey: k.ml.public_b64 }
        : kind === 'slh'
          ? { postQuantum: true, slhdsa128SecretKey: k.slh.secretKey }
          : {};
    const start = performance.now();
    const credential = JSON.parse(core!.issueCredential(JSON.stringify({ ...k.request, ...extra })));
    return { credential, millis: performance.now() - start };
  };

  const attempt = (work: () => void) => {
    try {
      setError('');
      work();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const start = () =>
    attempt(() => {
      const agent = newIdentity(core!);
      const made: Keys = {
        did: agent.did_key,
        seed: agent.seed_b64,
        ed: agent.public_b64,
        ml: JSON.parse(core!.generateMldsa()),
        slh: JSON.parse(core!.generateSlhdsa128()),
        request: {
          issuer: agent.did_key,
          ed25519Seed: agent.seed_b64,
          intent: { action: 'pay', target: 'invoice-42', resource: 'https://example.com/invoices/42' },
          now: iso(new Date()),
          validSeconds: 3600,
          credentialId: `urn:uuid:${crypto.randomUUID()}`,
        },
      };
      setKeys(made);
      setSigned({ ed: sign('ed', made) });
      setMode('none');
      setStripped(false);
    });

  const signTwo = () => attempt(() => setSigned((s) => ({ ...s, ml: sign('ml', keys!) })));

  const signSlh = () => {
    setBusy(true);
    // SLH-DSA signing takes a moment: let the button repaint first.
    window.setTimeout(() => {
      attempt(() => {
        const made = sign('slh', keys!);
        setSigned((s) => ({ ...s, slh: made }));
      });
      setBusy(false);
    }, 50);
  };

  const all = signed.ed && signed.ml && signed.slh ? (['ed', 'ml', 'slh'] as Kind[]) : null;

  /** The same credential with one byte changed: invoice-42 becomes invoice-43. */
  const changed = (credential: Json): Json => JSON.parse(JSON.stringify(credential).replace('invoice-42', 'invoice-43'));

  const bars = (['ed', 'ml', 'slh'] as Kind[]).flatMap((kind) => {
    const made = signed[kind];
    if (!made) return [];
    const proof = proofsOf(made.credential)[kind === 'ed' ? 0 : 1];
    return [{ name: NAMES[proof.cryptosuite], bytes: signatureBytes(proof.proofValue) }];
  });
  const widest = Math.max(1, ...bars.map((b) => b.bytes));

  const checked =
    core && keys && all && mode !== 'none'
      ? all.map((kind) => {
          const credential = signed[kind]!.credential;
          return {
            title: TITLES[kind],
            result: check(core, keys, kind, mode === 'tamper' ? changed(credential) : credential),
          };
        })
      : [];

  // The Ed25519 proof left on its own, as an ordinary one-proof credential.
  let downgrade: { edOnly: Check; both: Check } | null = null;
  if (core && keys && all && stripped) {
    const two = signed.ml!.credential;
    const one = { ...two, proof: proofsOf(two)[0] };
    downgrade = { edOnly: check(core, keys, 'ed', one), both: check(core, keys, 'ml', one) };
  }

  return (
    <>
      <Step id="classic" num="I" title="Sign the usual way">
        <p className={styles.said}>
          Make a throwaway agent and have it sign a small credential: pay invoice 42. This is the everyday signature,
          Ed25519, in the <code className="font-mono">eddsa-jcs-2022</code> format.
        </p>
        <CoreStatus {...state} />
        {core && (
          <div className={styles.row}>
            <button className={styles.button} onClick={start} disabled={busy}>
              {keys ? 'Start again with new keys' : 'Make an agent and sign'}
            </button>
          </div>
        )}
        {error && <div className={styles.error}>{error}</div>}
        {keys && signed.ed && (
          <>
            <div className={styles.card}>
              <div className={styles.label}>Credential</div>
              <div className={styles.mono}>
                {`issuer: ${short(keys.did)}\nintent: ${JSON.stringify(signed.ed.credential.credentialSubject.intent)}`}
              </div>
            </div>
            <Proofs signed={signed.ed} />
            <p className={styles.proved}>You just proved that the holder of this agent&apos;s key signed this payment.</p>
          </>
        )}
      </Step>

      <Step id="two-proofs" num="II" title="Add a post-quantum proof">
        <p className={styles.said}>
          Now sign the same credential with the hybrid profile. It makes <strong>two separate proofs</strong>, one with
          Ed25519 and one with ML-DSA-44. They are not mixed into one composite signature. Each can be read on its own.
        </p>
        <div className={styles.row}>
          <button className={styles.button} onClick={signTwo} disabled={!keys || busy}>
            Sign with two proofs
          </button>
        </div>
        {signed.ml && (
          <>
            <Proofs signed={signed.ml} />
            <p className={styles.proved}>You just put an everyday signature and a post-quantum one on the same payment.</p>
          </>
        )}
      </Step>

      <Step id="slh-dsa" num="III" title="A backup built on hashes">
        <p className={styles.said}>
          SLH-DSA rests only on hash functions, so it is a backup if a flaw is ever found in the lattice math behind
          ML-DSA. Here it goes next to the Ed25519 proof, in the{' '}
          <code className="font-mono">slhdsa128-jcs-2024</code> format.
        </p>
        <div className={styles.row}>
          <button className={styles.button} onClick={signSlh} disabled={!keys || busy}>
            {busy ? 'Signing…' : 'Sign with SLH-DSA'}
          </button>
        </div>
        {signed.slh && (
          <>
            <Proofs signed={signed.slh} />
            <p className={styles.said}>Signing took {num(Math.round(signed.slh.millis))} milliseconds on your device.</p>
            <p className={styles.proved}>You just signed the same payment with a signature that needs only hashing.</p>
          </>
        )}
        {bars.length > 1 && (
          <div className={local.bars} aria-label="Signature sizes, drawn to scale">
            <div className={styles.label}>Signature sizes, drawn to scale</div>
            {bars.map((b) => (
              <div key={b.name}>
                <div className={local.name}>
                  <span>{b.name}</span>
                  <span>{num(b.bytes)} bytes</span>
                </div>
                <div className={local.track}>
                  <div className={local.fill} style={{ width: `${(b.bytes / widest) * 100}%` }} />
                </div>
              </div>
            ))}
          </div>
        )}
      </Step>

      <Step id="check" num="IV" title="Check, change, strip">
        <p className={styles.said}>
          {all
            ? 'The verifier gets each public key it should check. Handing it a post-quantum key means that proof must be there.'
            : 'Sign all three above first.'}
        </p>
        <div className={styles.row}>
          <button
            className={`${styles.button} ${mode === 'check' ? styles.on : ''}`}
            onClick={() => setMode('check')}
            disabled={!all}
          >
            Check all three
          </button>
          <button
            className={`${styles.button} ${mode === 'tamper' ? styles.on : ''}`}
            onClick={() => setMode('tamper')}
            disabled={!all}
          >
            Change one byte and check again
          </button>
          <button
            className={`${styles.button} ${stripped ? styles.on : ''}`}
            onClick={() => setStripped(true)}
            disabled={!all}
          >
            Strip the ML-DSA proof
          </button>
        </div>
        {core && keys && all && mode !== 'none' && (
          <>
            {mode === 'tamper' && <p className={styles.said}>invoice-42 is now invoice-43. The proofs are untouched.</p>}
            <Verdicts rows={checked} />
            {checked.every((row) => row.result.valid === (mode === 'check')) && (
              <p className={styles.proved}>
                {mode === 'tamper'
                  ? 'You just proved that changing one byte breaks every one of these signatures.'
                  : 'You just proved that all three credentials are exactly what the agent signed.'}
              </p>
            )}
          </>
        )}
        {downgrade && (
          <>
            <p className={styles.said}>
              Someone deletes the ML-DSA proof from the two-proof credential and sends on the Ed25519 one alone. That
              Ed25519 signature is still real, so what happens depends on what the verifier asks for:
            </p>
            <Verdicts
              rows={[
                { title: 'A verifier that asks for Ed25519 only', result: downgrade.edOnly },
                { title: 'A verifier that requires both', result: downgrade.both },
              ]}
            />
            {downgrade.edOnly.valid && !downgrade.both.valid && (
              <p className={styles.proved}>
                You just proved that nobody can quietly downgrade this credential for a verifier that requires both.
              </p>
            )}
          </>
        )}
      </Step>
    </>
  );
}
