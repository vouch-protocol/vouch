'use client';

import React, { useState } from 'react';

import CoreStatus from '../_shared/CoreStatus';
import styles from '../_shared/demo.module.css';
import { iso, newIdentity, useCore, type Identity, type Json } from '../_shared/wasm';
import own from './PacingDemos.module.css';
import { checkedWith, NEEDS, randomDigest, refusal, rule, signAs } from './pacing';

/**
 * Human review behind machine work: each reviewer signs the hours spent on
 * the model, and a step runs only when enough unspent hours stand behind its
 * compute. Runs the core's pacing.oversight rules.
 */

const COMPUTE_HOURS = 32;
const RATIO = 0.25;
const PERIOD = '2026-12';

type Asked = { step: number; allowed: boolean; words: string };
type World = { ledger: Json; accumulation: Json; operator: Identity };

export default function Review() {
  const state = useCore([...NEEDS]);
  const { core } = state;
  const [hours, setHours] = useState<[number, number]>([6, 4]);
  const [world, setWorld] = useState<World | null>(null);
  const [asked, setAsked] = useState<Asked | null>(null);
  const [error, setError] = useState('');

  const needed = COMPUTE_HOURS * RATIO;

  const askFor = (step: number, current: World) => {
    if (!core) return;
    const now = iso(new Date());
    try {
      const answer = rule(core, 'pacing.oversight.authorizeStep', {
        operator: current.operator.did_key,
        stepId: `step-${step}`,
        computeMeasure: COMPUTE_HOURS,
        accumulation: current.accumulation,
        ratio: RATIO,
        ledger: current.ledger,
        validFrom: now,
      });
      const signed = signAs(core, current.operator, answer.credential);
      const { reasons } = rule(core, 'pacing.oversight.verifyAuthorization', {
        authorization: signed,
        publicKey: current.operator.multikey,
        expectedRatio: RATIO,
        ...checkedWith(core, current.operator),
      });
      setWorld({ ...current, ledger: answer.ledger });
      setAsked({
        step,
        allowed: reasons.length === 0,
        words:
          reasons.length === 0
            ? `signed permission for step ${step}: ${signed.credentialSubject.oversightMeasure} review hours behind ${COMPUTE_HOURS} compute hours`
            : `why: ${reasons.join(', ')}`,
      });
    } catch (e) {
      setAsked({ step, allowed: false, words: `why: ${refusal(e)}` });
    }
  };

  const start = () => {
    if (!core) return;
    try {
      const operator = newIdentity(core);
      const model = randomDigest();
      const now = iso(new Date());
      const receipts: Json[] = [];
      const publicKeys: Record<string, string> = {};
      const reviewers: Identity[] = [];
      hours.forEach((spent, i) => {
        const reviewer = newIdentity(core);
        reviewers.push(reviewer);
        publicKeys[reviewer.did_key] = reviewer.multikey;
        const { credential } = rule(core, 'pacing.oversight.oversightReceipt', {
          performer: reviewer.did_key,
          nonce: `review-${i + 1}`,
          artifactDigests: [model],
          measure: spent,
          workClass: 'human-review',
          period: PERIOD,
          validFrom: now,
        });
        receipts.push(signAs(core, reviewer, credential));
      });
      const found = rule(core, 'pacing.oversight.accumulate', {
        receipts,
        stepArtifacts: [model],
        period: PERIOD,
        publicKeys,
        ...checkedWith(core, ...reviewers),
      });
      const fresh = { ledger: found.ledger, accumulation: found.accumulation, operator };
      setError('');
      askFor(1, fresh);
    } catch (e) {
      setError(refusal(e));
    }
  };

  const setOne = (i: 0 | 1, value: number) => {
    setHours((h) => (i === 0 ? [value, h[1]] : [h[0], value]));
    setWorld(null);
    setAsked(null);
  };

  return (
    <div className={styles.demo}>
      <p className={styles.said}>
        The lab wants to run a training step that uses {COMPUTE_HOURS} hours of compute. Its rule says every hour of
        compute needs {RATIO} hours of human review on that same model, so this step needs {needed}. Each reviewer signs
        a receipt for the hours they spent. The reviewers and the lab are throwaway keys made in your browser.
      </p>
      <CoreStatus {...state} />
      {core && (
        <div className={own.lines}>
          {(['Reviewer A', 'Reviewer B'] as const).map((name, i) => (
            <div key={name} className={styles.card}>
              <label className={styles.label} htmlFor={`pacing-reviewer-${i}`}>
                {name}: {hours[i]} hours of review
              </label>
              <input
                id={`pacing-reviewer-${i}`}
                className={own.slider}
                type="range"
                min={0}
                max={10}
                value={hours[i]}
                onChange={(e) => setOne(i as 0 | 1, Number(e.target.value))}
              />
            </div>
          ))}
        </div>
      )}
      {core && (
        <div className={styles.row}>
          <button className={styles.button} onClick={start}>
            Sign the reviews and ask to run the step
          </button>
          <button
            className={styles.button}
            onClick={() => world && askFor((asked?.step ?? 1) + 1, world)}
            disabled={!world || !asked?.allowed}
          >
            Run another step on the same reviews
          </button>
        </div>
      )}
      {error && <div className={styles.error}>{error}</div>}
      {asked && (
        <>
          <div className={styles.card} role="status">
            <span className={`${styles.badge} ${asked.allowed ? styles.allow : styles.deny}`}>
              {asked.allowed ? `✓ STEP ${asked.step} ALLOWED` : `✕ STEP ${asked.step} REFUSED`}
            </span>
            <div className={styles.mono}>{asked.words}</div>
          </div>
          <p className={styles.proved}>
            {asked.allowed &&
              `You just proved step ${asked.step} has at least ${needed} hours of signed human review behind it, from reviewers whose signatures your browser checked.`}
            {!asked.allowed &&
              asked.step === 1 &&
              `You just proved a step with too little review is refused: ${hours[0] + hours[1]} signed hours is less than the ${needed} it needs.`}
            {!asked.allowed &&
              asked.step > 1 &&
              'You just proved review hours count once: the hours behind the first step are spent, so they cannot carry a second one.'}
          </p>
        </>
      )}
    </div>
  );
}
