'use client';

import React, { useState } from 'react';

import CoreStatus from '../_shared/CoreStatus';
import styles from '../_shared/demo.module.css';
import { iso, newIdentity, short, useCore, type Identity, type Json } from '../_shared/wasm';
import own from './PacingDemos.module.css';
import { checkedWith, NEEDS, refusal, rule, signAs } from './pacing';

/**
 * Safety thresholds fixed before testing: the lab commits to its lines and signs
 * the commitment, then opens one while the rest stay hidden. Runs the core's
 * pacing.redline rules.
 */

const LINES = [
  { name: 'cyber', measurement: 'cyber-attack skill score', comparison: '>=', value: 0.5, consequence: 'halt' },
  { name: 'bio', measurement: 'bio-risk uplift score', comparison: '>=', value: 0.2, consequence: 'halt' },
  { name: 'copies', measurement: 'copies of itself made', comparison: '>', value: 0, consequence: 'halt' },
];
// The test result the lab gets later, on the "bio" line.
const MEASURED = 0.25;
const MOVED_TO = 0.3;

type Published = { operator: Identity; policy: Json; signed: Json };
type Opened = { reveal: Json; reasons: string[]; moved: boolean; crossed: boolean };

export default function SafetyLines() {
  const state = useCore([...NEEDS]);
  const { core } = state;
  const [published, setPublished] = useState<Published | null>(null);
  const [opened, setOpened] = useState<Opened | null>(null);
  const [error, setError] = useState('');

  const publish = () => {
    if (!core) return;
    try {
      const operator = newIdentity(core);
      const { policy } = rule(core, 'pacing.redline.commitPolicy', { thresholds: LINES });
      const { credential } = rule(core, 'pacing.redline.publishPolicy', {
        operator: operator.did_key,
        policy,
        validFrom: iso(new Date()),
      });
      setPublished({ operator, policy, signed: signAs(core, operator, credential) });
      setOpened(null);
      setError('');
    } catch (e) {
      setError(refusal(e));
    }
  };

  const open = (moved: boolean) => {
    if (!core || !published) return;
    try {
      const { reveal } = rule(core, 'pacing.redline.openThreshold', { policy: published.policy, name: 'bio' });
      if (moved) reveal.threshold.value = MOVED_TO;
      const { reasons } = rule(core, 'pacing.redline.verifyOpen', {
        reveal,
        policy: published.signed,
        operatorPublicKey: published.operator.multikey,
        ...checkedWith(core, published.operator),
      });
      const { crossed } = rule(core, 'pacing.redline.crossed', { threshold: reveal.threshold, measured: MEASURED });
      setOpened({ reveal, reasons, moved, crossed });
      setError('');
    } catch (e) {
      setError(refusal(e));
    }
  };

  const good = opened !== null && opened.reasons.length === 0;

  return (
    <div className={styles.demo}>
      <p className={styles.said}>
        Before testing a new model, the lab writes down its safety thresholds: the lines that mean
        &ldquo;stop&rdquo;. It publishes a signed commitment to them, which shows nobody the numbers. Later it can
        open one line, and anyone can check that this line is the one it committed to. Your browser made the lab&apos;s throwaway
        keys and does every step here.
      </p>
      <CoreStatus {...state} />
      {core && (
        <div className={own.lines}>
          {LINES.map((line) => (
            <div key={line.name} className={styles.card}>
              <div className={styles.label}>{line.name}</div>
              <div className={styles.mono}>
                {`${line.measurement} ${line.comparison} ${line.value}\nthen: ${line.consequence}`}
              </div>
            </div>
          ))}
        </div>
      )}
      {core && (
        <div className={styles.row}>
          <button className={styles.button} onClick={publish}>
            1. Commit to these lines and sign
          </button>
        </div>
      )}
      {error && <div className={styles.error}>{error}</div>}
      {published && (
        <>
          <div className={styles.card}>
            <div className={styles.label}>What the lab publishes</div>
            <div className={styles.mono}>
              {`signed by ${short(published.operator.did_key)}\n`}
              {`commitment: ${short(published.signed.credentialSubject.root)}\n`}
              {`${published.signed.credentialSubject.cardinality} lines, values hidden`}
            </div>
          </div>
          <p className={styles.said}>
            Testing ends. The bio-risk uplift score comes back at {MEASURED}. Now the lab opens its &ldquo;bio&rdquo;
            line.
          </p>
          <div className={styles.row}>
            <button className={styles.button} onClick={() => open(false)}>
              2. Open the line as committed
            </button>
            <button className={styles.button} onClick={() => open(true)}>
              Open it, but say the line was {MOVED_TO}
            </button>
          </div>
        </>
      )}
      {opened && (
        <>
          <div className={styles.card} role="status">
            <span className={`${styles.badge} ${good ? styles.allow : styles.deny}`}>
              {good ? '✓ MATCHES THE COMMITMENT' : '✕ REFUSED'}
            </span>
            <div className={styles.mono}>
              {`opened: ${opened.reveal.threshold.measurement} ${opened.reveal.threshold.comparison} ${opened.reveal.threshold.value}\n`}
              {good
                ? `${MEASURED} ${opened.crossed ? 'crosses this line, so the lab must halt' : 'stays inside this line'}`
                : `why: ${opened.reasons.join(', ')}`}
            </div>
          </div>
          <p className={styles.proved}>
            {good === opened.moved && 'This is not the answer the rule should give, so it proves nothing.'}
            {good &&
              !opened.moved &&
              'You just proved this line was fixed before the test: it matches what the lab signed, and the other two lines stay hidden.'}
            {!good &&
              opened.moved &&
              'You just proved a line cannot move after the results come in: any other value fails against the signed commitment.'}
          </p>
        </>
      )}
    </div>
  );
}
