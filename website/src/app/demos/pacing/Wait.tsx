'use client';

import React, { useState } from 'react';

import CoreStatus from '../_shared/CoreStatus';
import styles from '../_shared/demo.module.css';
import { short, useCore, type Json } from '../_shared/wasm';
import own from './PacingDemos.module.css';
import { randomDigest, refusal, rule } from './pacing';

/**
 * A wait anyone can check: the bigger the step up, the more SHA-256 hashes
 * must run one after another, starting from the log and the step's own
 * registration. Runs the core's pacing.fuse rules.
 */

// Smaller than the default numbers, so a wait takes about a second here.
const PARAMETERS = { baseSteps: 50000, stepsPerUnit: 100000, exponent: 1.5, maxSteps: 3000000 };
const CHECKPOINT_EVERY = 10000;

type Done = { seed: string; logRoot: string; registration: string; steps: number; proof: Json; ms: number };
type Check = { valid: boolean; ms: number; what: 'honest' | 'checkpoint' | 'early' };

const time = <T,>(work: () => T): [T, number] => {
  const start = performance.now();
  const out = work();
  return [out, Math.round(performance.now() - start)];
};

export default function Wait() {
  const state = useCore(['limitsRules']);
  const { core } = state;
  const [size, setSize] = useState(4);
  const [done, setDone] = useState<Done | null>(null);
  const [check, setCheck] = useState<Check | null>(null);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');

  const steps = core ? (rule(core, 'pacing.fuse.requiredSteps', { increment: size, parameters: PARAMETERS }).steps as number) : 0;

  // Let the page show "working" before the hashing holds the browser.
  const later = (label: string, work: () => void) => {
    setBusy(label);
    setError('');
    setTimeout(() => {
      try {
        work();
      } catch (e) {
        setError(refusal(e));
      } finally {
        setBusy('');
      }
    }, 30);
  };

  const runWait = () =>
    later('Running the wait…', () => {
      if (!core) return;
      const logRoot = randomDigest();
      const registration = randomDigest();
      const { seed } = rule(core, 'pacing.fuse.deriveSeed', { logRoot, registrationDigest: registration });
      const [answer, ms] = time(() => rule(core, 'pacing.fuse.evaluate', { seed, steps, checkpointInterval: CHECKPOINT_EVERY }));
      setDone({ seed, logRoot, registration, steps, proof: answer.proof, ms });
      setCheck(null);
    });

  const verify = (what: Check['what']) =>
    later('Redoing every hash…', () => {
      if (!core || !done) return;
      let proof = done.proof;
      if (what === 'checkpoint') {
        proof = structuredClone(proof);
        proof.checkpoints[1] = proof.checkpoints[2];
      }
      if (what === 'early') {
        // A chain started from an older log, before this step was registered.
        const { seed } = rule(core, 'pacing.fuse.deriveSeed', {
          logRoot: randomDigest(),
          registrationDigest: done.registration,
        });
        proof = rule(core, 'pacing.fuse.evaluate', { seed, steps: done.steps, checkpointInterval: CHECKPOINT_EVERY }).proof;
      }
      const [answer, ms] = time(() => rule(core, 'pacing.fuse.verify', { seed: done.seed, steps: done.steps, proof }));
      setCheck({ valid: answer.valid === true, ms, what });
    });

  return (
    <div className={styles.demo}>
      <p className={styles.said}>
        A lab wants to release a stronger model. The rule: the bigger the step up, the longer it must wait first. The
        wait is a chain of SHA-256 hashes, each one fed by the one before, so it cannot be split up or sped up. It
        starts from the public log and this step&apos;s own registration, so it cannot start early either. Your
        browser does the waiting and the checking here, with throwaway values made on this page.
      </p>
      <CoreStatus {...state} />
      {core && (
        <>
          <div className={styles.card}>
            <label className={styles.label} htmlFor="pacing-size">
              How big is the step up? {size} of 9
            </label>
            <input
              id="pacing-size"
              className={own.slider}
              type="range"
              min={0}
              max={9}
              value={size}
              onChange={(e) => {
                setSize(Number(e.target.value));
                setDone(null);
                setCheck(null);
              }}
            />
            <div className={styles.mono}>The rule asks for {steps.toLocaleString('en-US')} hashes in a row.</div>
          </div>
          <div className={styles.row}>
            <button className={styles.button} onClick={runWait} disabled={!!busy}>
              Run the wait
            </button>
          </div>
        </>
      )}
      {busy && <div className={styles.mono}>{busy}</div>}
      {error && <div className={styles.error}>{error}</div>}
      {done && (
        <>
          <div className={styles.card}>
            <div className={styles.label}>The proof of the wait</div>
            <div className={styles.mono}>
              {`${done.steps.toLocaleString('en-US')} hashes in ${done.ms} ms\n`}
              {`${done.proof.checkpoints.length} checkpoints along the way\n`}
              {`last hash: ${short(done.proof.output)}`}
            </div>
          </div>
          <div className={styles.row}>
            <button className={styles.button} onClick={() => verify('honest')} disabled={!!busy}>
              Check the wait
            </button>
            <button className={styles.button} onClick={() => verify('checkpoint')} disabled={!!busy}>
              Try a shortcut: change one checkpoint
            </button>
            <button className={styles.button} onClick={() => verify('early')} disabled={!!busy}>
              Try starting before the step was registered
            </button>
          </div>
        </>
      )}
      {check && (
        <>
          <div className={styles.card} role="status">
            <span className={`${styles.badge} ${check.valid ? styles.allow : styles.deny}`}>
              {check.valid ? '✓ THE WAIT HAPPENED' : '✕ REFUSED'}
            </span>
            <div className={styles.mono}>Checked by redoing the hashes, in {check.ms} ms.</div>
          </div>
          <p className={styles.proved}>
            {check.valid !== (check.what === 'honest') && 'This is not the answer the rule should give, so it proves nothing.'}
            {check.valid && check.what === 'honest' &&
              'You just proved the wait really happened: your browser redid every hash from the registered start and got the same answer.'}
            {!check.valid && check.what === 'checkpoint' &&
              'You just proved there is no shortcut: change one checkpoint and the whole wait is refused.'}
            {!check.valid && check.what === 'early' &&
              'You just proved the wait cannot start early: a chain begun before the step was registered starts from the wrong place, so it is refused.'}
          </p>
        </>
      )}
    </div>
  );
}
