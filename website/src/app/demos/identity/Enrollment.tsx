'use client';

import React, { useEffect, useState } from 'react';

import CoreStatus from '../_shared/CoreStatus';
import styles from '../_shared/demo.module.css';
import {
  KEY_CALLS,
  iso,
  issue,
  mldsaKeysOf,
  newIdentity,
  short,
  signBoth,
  useCore,
  type Core,
  type Identity,
  type Json,
} from '../_shared/wasm';

/**
 * A root gives a phone a grant, the phone acts under it, and the core's
 * verifier decides each case. Keys, DIDs and signatures are all made in the
 * browser. Each signer signs with Ed25519 and ML-DSA, and the verifier, which
 * knows each one's ML-DSA key, checks both.
 */

const INVOICE = 'https://api.bank/invoices/42';

const CASES = [
  { id: 'ok', label: 'The phone charges within its grant' },
  { id: 'revoked', label: 'The phone was lost, and the server revoked it' },
  { id: 'other-device', label: 'A tablet presents the phone’s grant' },
  { id: 'exceeds', label: 'The phone asks for something the grant never named' },
] as const;

type CaseId = (typeof CASES)[number]['id'];

const PROVED: Record<CaseId, string> = {
  ok: 'You just proved that the phone can act with its own key, and the server can trace the call back to the root.',
  revoked: 'You just proved that a lost phone is stopped by name, while its signature stays perfectly good.',
  'other-device': 'You just proved that a grant only works for the device it names.',
  exceeds: 'You just proved that a device cannot reach past its grant, even with a good signature.',
};

type World = { root: Identity; phone: Identity; tablet: Identity; grant: Json; action: Json };

function begin(core: Core): World {
  const [root, phone, tablet] = [0, 1, 2].map(() => newIdentity(core));
  const grant = issue(
    core,
    root,
    { action: 'charge', target: 'api.bank', resource: 'https://api.bank/invoices', delegatee: phone.did_key },
    { seconds: 3600 },
  );
  const action = issue(
    core,
    phone,
    { action: 'charge', target: 'api.bank', resource: INVOICE },
    { seconds: 3600, parent: grant },
  );
  return { root, phone, tablet, grant, action };
}

/** The phone's action, changed and signed again by hand, past what the signer would agree to. */
function resign(core: Core, action: Json, by: Identity, change: (body: Json) => void): Json {
  const body = structuredClone(action);
  delete body.proof;
  change(body);
  return signBoth(core, body, by, iso(new Date()));
}

type Shown = { id: CaseId; sender: string; resource: string; valid: boolean; reason: string | null };

export default function Enrollment() {
  const state = useCore([...KEY_CALLS, 'issueCredential', 'signDual', 'verifyDecision']);
  const { core } = state;
  const [world, setWorld] = useState<World | null>(null);
  const [shown, setShown] = useState<Shown | null>(null);

  useEffect(() => {
    if (core) setWorld(begin(core));
  }, [core]);

  const run = (id: CaseId) => {
    if (!core || !world) return;
    let credential = world.action;
    if (id === 'other-device') {
      credential = resign(core, world.action, world.tablet, (body) => {
        body.issuer = world.tablet.did_key;
      });
    } else if (id === 'exceeds') {
      credential = resign(core, world.action, world.phone, (body) => {
        body.credentialSubject.intent.resource = 'https://api.bank/payouts';
      });
    }
    const revoked = { version: 1, revoked: [{ did: world.phone.did_key, at: iso(new Date()) }] };
    const verdict = JSON.parse(
      core.verifyDecision(
        JSON.stringify({
          credential,
          now: iso(new Date()),
          clockSkewSeconds: 30,
          checkStatus: false,
          trustedRoot: [world.root.did_key],
          mldsaKeys: mldsaKeysOf(world.root, world.phone, world.tablet),
          ...(id === 'revoked' && { revokedList: JSON.stringify(revoked) }),
        }),
      ),
    );
    setShown({
      id,
      sender: credential.issuer,
      resource: credential.credentialSubject.intent.resource,
      valid: verdict.valid,
      reason: verdict.reason,
    });
  };

  return (
    <div className={styles.demo}>
      <p className={styles.said}>
        Each device makes its own key, and the root signs a limited grant to that device&apos;s DID. The private key
        never travels between devices. The keys here are throwaway.
      </p>
      <CoreStatus {...state} />
      {world && (
        <>
          <div className={styles.card}>
            <div className={styles.label}>The root’s signed grant to the phone</div>
            <div className={styles.mono}>
              root {short(world.root.did_key)}
              {'\n'}phone {short(world.phone.did_key)}
              {'\n'}tablet {short(world.tablet.did_key)}
              {'\n'}may {world.grant.credentialSubject.intent.action} {world.grant.credentialSubject.intent.resource}
            </div>
          </div>
          <div className={styles.row}>
            {CASES.map((c) => (
              <button
                key={c.id}
                className={`${styles.button}${shown?.id === c.id ? ' ' + styles.on : ''}`}
                onClick={() => run(c.id)}
              >
                {c.label}
              </button>
            ))}
          </div>
        </>
      )}
      {shown && (
        <>
          <div className={styles.card} role="status">
            <span className={`${styles.badge} ${shown.valid ? styles.allow : styles.deny}`}>
              {shown.valid ? '✓ VERIFIED' : '✕ REJECTED'}
            </span>
            <div className={styles.mono}>
              signed by {short(shown.sender)}
              {'\n'}charge {shown.resource}
              {shown.reason ? `\nreason: ${shown.reason}` : ''}
            </div>
          </div>
          {shown.valid === (shown.id === 'ok') && <p className={styles.proved}>{PROVED[shown.id]}</p>}
        </>
      )}
    </div>
  );
}
