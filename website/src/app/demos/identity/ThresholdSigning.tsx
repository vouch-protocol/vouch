'use client';

import React, { useEffect, useState } from 'react';

import CoreStatus from '../_shared/CoreStatus';
import styles from '../_shared/demo.module.css';
import { short, toB64, useCore, type Core, type Json } from '../_shared/wasm';

/**
 * FROST(Ed25519) threshold signing, run for real in the browser: three key
 * shares, a two-round signing ceremony by whoever is chosen, and a check of the
 * result with an ordinary Ed25519 verify.
 */

const CUSTODIANS = ['Custodian A', 'Custodian B', 'Custodian C'];
const MESSAGE = 'Pay invoice 42 from the shared account';

type Group = { shares: Json[]; group_public_key: { verifying_key: string } };
type Result = { signature: string; good: boolean; altered: boolean; names: string[] } | { refused: string };

/** Round one (commit), round two (sign a share), then combine the shares. */
function sign(core: Core, group: Group, chosen: number[]): string {
  const message = toB64(MESSAGE);
  const signers = chosen.map((i) => {
    const share = group.shares[i];
    return { share, ...JSON.parse(core.thresholdCommit(JSON.stringify(share))) };
  });
  const commitments = JSON.stringify(Object.fromEntries(signers.map((s) => [s.share.identifier, s.commitments])));
  const shares = Object.fromEntries(
    signers.map((s) => [
      s.share.identifier,
      core.thresholdSignShare(message, JSON.stringify(s.share), s.nonces, commitments),
    ]),
  );
  return core.thresholdAggregate(message, commitments, JSON.stringify(shares), JSON.stringify(group.group_public_key));
}

export default function ThresholdSigning() {
  const state = useCore(['thresholdGenerateKey', 'thresholdCommit', 'thresholdSignShare', 'thresholdAggregate']);
  const { core } = state;
  const [group, setGroup] = useState<Group | null>(null);
  const [chosen, setChosen] = useState<number[]>([0, 1]);
  const [result, setResult] = useState<Result | null>(null);

  useEffect(() => {
    if (core) setGroup(JSON.parse(core.thresholdGenerateKey(2, 3)));
  }, [core]);

  const toggle = (i: number) => {
    setResult(null);
    setChosen((c) => (c.includes(i) ? c.filter((x) => x !== i) : [...c, i].sort()));
  };

  const run = () => {
    if (!core || !group) return;
    try {
      const signature = sign(core, group, chosen);
      const key = group.group_public_key.verifying_key;
      setResult({
        signature,
        good: core.ed25519Verify(key, toB64(MESSAGE), signature),
        altered: core.ed25519Verify(key, toB64(MESSAGE.replace('42', '43')), signature),
        names: chosen.map((i) => CUSTODIANS[i]),
      });
    } catch (e) {
      setResult({ refused: e instanceof Error ? e.message : String(e) });
    }
  };

  return (
    <div className={styles.demo}>
      <p className={styles.said}>
        Your browser makes one group key in three shares, so that any two can sign together. Signing never puts the key
        back together. In this demo all three shares sit in this tab; in real use each custodian keeps one on their own
        machine. The keys are throwaway.
      </p>
      <CoreStatus {...state} />
      {core && group && (
        <>
          <div className={styles.card}>
            <div className={styles.label}>Group public key</div>
            <div className={styles.mono}>{core.didKeyFromEd25519(group.group_public_key.verifying_key)}</div>
          </div>
          <div className={styles.card}>
            <div className={styles.label}>Message to sign</div>
            <div className={styles.mono}>{MESSAGE}</div>
          </div>
          <div className={styles.row}>
            {CUSTODIANS.map((name, i) => (
              <button
                key={name}
                className={`${styles.button}${chosen.includes(i) ? ' ' + styles.on : ''}`}
                aria-pressed={chosen.includes(i)}
                onClick={() => toggle(i)}
              >
                {chosen.includes(i) ? '✓ ' : ''}
                {name}
              </button>
            ))}
          </div>
          <div className={styles.row}>
            <button className={styles.button} onClick={run} disabled={chosen.length === 0}>
              Sign with the chosen custodians
            </button>
          </div>
        </>
      )}
      {result && 'refused' in result && (
        <>
          <div className={styles.card} role="status">
            <span className={`${styles.badge} ${styles.deny}`}>✕ NO SIGNATURE</span>
            <div className={styles.mono}>{result.refused}</div>
          </div>
          <p className={styles.proved}>You just proved that one share alone cannot sign for the group.</p>
        </>
      )}
      {result && 'signature' in result && (
        <>
          <div className={styles.card} role="status">
            <span className={`${styles.badge} ${result.good ? styles.allow : styles.deny}`}>
              {result.good ? '✓ SIGNATURE VERIFIES' : '✕ DOES NOT VERIFY'}
            </span>
            <div className={styles.mono}>
              signed by {result.names.join(' + ')}
              {'\n'}signature {short(result.signature)}
              {'\n'}checked against invoice 43 instead: {result.altered ? 'verifies' : 'refused'}
            </div>
          </div>
          <p className={styles.proved}>
            You just proved that {result.names.length} of 3 custodians made one ordinary Ed25519 signature that checks
            against the group key.
          </p>
        </>
      )}
    </div>
  );
}
