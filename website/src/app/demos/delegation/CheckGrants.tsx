'use client';

import React, { useEffect, useState } from 'react';

import CoreStatus from '../_shared/CoreStatus';
import styles from '../_shared/demo.module.css';
import { iso, issue, newIdentity, short, useCore, type Core, type Json } from '../_shared/wasm';

/**
 * Checking the signatures of a grant chain without signing anything: the core's
 * checkParentGrants, on grants made fresh in the browser.
 */

const CASES = [
  { id: 'as-given', label: 'Check the two grants as they arrived' },
  { id: 'first', label: 'Widen the first grant after it was signed' },
  { id: 'second', label: 'Widen the second grant after it was signed' },
] as const;

type CaseId = (typeof CASES)[number]['id'];

type World = { names: [string, string, string]; chain: [Json, Json] };

type Answer = { refusal: string | null; unchecked: unknown[] };

const said = (grant: Json) => `${grant.credentialSubject.intent.action} ${grant.credentialSubject.intent.resource}`;

function begin(core: Core): World {
  const [company, agent, helper] = [0, 1, 2].map(() => newIdentity(core));
  const first = issue(core, company, { action: 'read', resource: 'reports', delegatee: agent.did_key }, { seconds: 3600 });
  const second = issue(
    core,
    agent,
    { action: 'read', resource: 'reports/q3', delegatee: helper.did_key },
    { seconds: 3600, parent: first },
  );
  return { names: [company.did_key, agent.did_key, helper.did_key], chain: [first, second] };
}

export default function CheckGrants() {
  const state = useCore(['checkParentGrants']);
  const { core } = state;
  const [world, setWorld] = useState<World | null>(null);
  const [picked, setPicked] = useState<CaseId | null>(null);
  const [answer, setAnswer] = useState<Answer | null>(null);

  useEffect(() => {
    if (core) setWorld(begin(core));
  }, [core]);

  const check = (id: CaseId) => {
    if (!core || !world) return;
    const chain = structuredClone(world.chain);
    if (id !== 'as-given') chain[id === 'first' ? 0 : 1].credentialSubject.intent.resource = '*';
    setAnswer(JSON.parse(core.checkParentGrants(JSON.stringify({ parentCredential: chain, now: iso(new Date()) }))));
    setPicked(id);
  };

  const unchecked = !answer?.refusal && !!answer?.unchecked.length;
  const refused = !!answer?.refusal || unchecked;

  const [company, agent, helper] = world?.names ?? ['', '', ''];

  return (
    <div className={styles.demo}>
      <p className={styles.said}>
        A helper is handed two grants and wants to know they are sound before it signs anything under them. The check
        needs only the grants themselves. Your browser made three throwaway keys and signed both.
      </p>
      <CoreStatus {...state} />
      {world && (
        <>
          <div className={styles.card}>
            <div className={styles.label}>The chain</div>
            <div className={styles.mono}>
              {short(company)} gives {short(agent)}: {said(world.chain[0])}
              {'\n'}
              {short(agent)} gives {short(helper)}: {said(world.chain[1])}
            </div>
          </div>
          <div className={styles.row}>
            {CASES.map((c) => (
              <button
                key={c.id}
                className={`${styles.button}${picked === c.id ? ' ' + styles.on : ''}`}
                onClick={() => check(c.id)}
              >
                {c.label}
              </button>
            ))}
          </div>
        </>
      )}
      {picked && answer && (
        <>
          <div className={styles.card} role="status">
            <span className={`${styles.badge} ${refused ? styles.deny : styles.allow}`}>
              {refused ? '✕ REFUSED' : '✓ SIGNATURES CHECK OUT'}
            </span>
            <div className={styles.mono}>
              {answer.refusal ??
                (unchecked
                  ? 'some signatures could not be checked with the keys at hand'
                  : 'every grant was signed by the key its issuer names')}
            </div>
          </div>
          <p className={styles.proved}>
            {answer.refusal
              ? 'You just proved that a grant edited after signing is caught before anyone signs under it, and the answer names who issued it.'
              : unchecked
                ? 'Some grants could not be checked here, so nothing should be signed under them yet.'
                : 'You just proved that both grants carry good signatures, using no private key and signing nothing.'}
          </p>
        </>
      )}
    </div>
  );
}
