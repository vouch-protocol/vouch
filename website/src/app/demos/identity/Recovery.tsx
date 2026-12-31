'use client';

import React, { useEffect, useState } from 'react';

import CoreStatus from '../_shared/CoreStatus';
import styles from '../_shared/demo.module.css';
import { KEY_CALLS, newIdentity, short, useCore, type Identity } from '../_shared/wasm';

/**
 * A fresh identity split into five recovery shares, any three of which bring
 * it back, run by the core's recovery calls.
 */

const TOTAL = 5;
const THRESHOLD = 3;

type World = { root: Identity; shares: string[] };

type Result = { same: boolean; did: string; count: number } | { refused: string };

export default function Recovery() {
  const state = useCore([...KEY_CALLS, 'recoverySplitIdentity', 'recoveryRecoverIdentity']);
  const { core } = state;
  const [world, setWorld] = useState<World | null>(null);
  const [held, setHeld] = useState<number[]>([0, 2]);
  const [result, setResult] = useState<Result | null>(null);

  useEffect(() => {
    if (!core) return;
    const root = newIdentity(core);
    setWorld({ root, shares: JSON.parse(core.recoverySplitIdentity(root.seed_b64, THRESHOLD, TOTAL)) });
  }, [core]);

  const toggle = (i: number) => {
    setResult(null);
    setHeld((h) => (h.includes(i) ? h.filter((x) => x !== i) : [...h, i].sort()));
  };

  const recover = () => {
    if (!core || !world) return;
    try {
      const back = JSON.parse(core.recoveryRecoverIdentity(JSON.stringify(held.map((i) => world.shares[i])), ''));
      setResult({
        same: back.did === world.root.did_key && back.seed === world.root.seed_b64,
        did: back.did,
        count: held.length,
      });
    } catch (e) {
      setResult({ refused: e instanceof Error ? e.message : String(e) });
    }
  };

  return (
    <div className={styles.demo}>
      <p className={styles.said}>
        The root identity splits into {TOTAL} shares, any {THRESHOLD} of which bring it back exactly. Give them to
        people you trust or keep them in separate places. Your browser made this throwaway identity and split it.
      </p>
      <CoreStatus {...state} />
      {world && (
        <>
          <div className={styles.card}>
            <div className={styles.label}>Original root identity</div>
            <div className={styles.mono}>{world.root.did_key}</div>
          </div>
          <div className={styles.row}>
            {world.shares.map((share, i) => (
              <button
                key={share}
                className={`${styles.button}${held.includes(i) ? ' ' + styles.on : ''}`}
                aria-pressed={held.includes(i)}
                onClick={() => toggle(i)}
              >
                {held.includes(i) ? '✓ ' : ''}share {i + 1}
              </button>
            ))}
          </div>
          <div className={styles.mono}>
            {held.map((i) => `share ${i + 1}: ${short(world.shares[i])}`).join('\n')}
          </div>
          <div className={styles.row}>
            <button className={styles.button} onClick={recover} disabled={held.length === 0}>
              Rebuild the identity
            </button>
          </div>
        </>
      )}
      {result && 'refused' in result && (
        <>
          <div className={styles.card} role="status">
            <span className={`${styles.badge} ${styles.deny}`}>✕ REFUSED</span>
            <div className={styles.mono}>{result.refused}</div>
          </div>
          <p className={styles.proved}>You just proved that too few shares bring nothing back.</p>
        </>
      )}
      {result && 'same' in result && (
        <>
          <div className={styles.card} role="status">
            <span className={`${styles.badge} ${result.same ? styles.allow : styles.deny}`}>
              {result.same ? '✓ SAME IDENTITY' : '✕ DIFFERENT'}
            </span>
            <div className={styles.mono}>{result.did}</div>
          </div>
          <p className={styles.proved}>
            {result.same
              ? `You just proved that ${result.count} of ${TOTAL} shares rebuild the same DID and the same private key.`
              : 'The shares rebuilt a different identity, so this backup cannot be trusted.'}
          </p>
        </>
      )}
    </div>
  );
}
