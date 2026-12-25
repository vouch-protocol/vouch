/**
 * Robot limits are read strictly, everywhere they enter.
 * Mirrors tests/test_robot_limits_strict.py.
 *
 * An action or motion sample that does not say whether a person is near is
 * checked as if one were. A scope member whose value is undefined is reported,
 * never dropped. A digest says "checked" only for a scope it could read. A
 * sub-grant is checked against its signed parent.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import { describe, it, expect } from 'vitest';

import { Signer, encodeEd25519Public } from '../src';
import {
  attenuates,
  buildPhysicalScopeCredential,
  checkPhysicalAction,
  scopeProblems,
  verifyPhysicalScopeCredential,
} from '../src/robotics/capability';
import { MotionCollector } from '../src/robotics/liveness';
import { rcall } from '../src/robotics/core-bridge';
import { buildDelegationLease } from '../src/robotics/lease';
import * as dtn from '../src/robotics/dtn';

type Obj = Record<string, any>;

const VECTOR = JSON.parse(
  fs.readFileSync(path.join(__dirname, '../../../test-vectors/robotics/scope_vector.json'), 'utf-8')
) as Obj;

const NEAR_ONLY = { maxSpeedNearHumansMps: 0.1 };
const SPHERE = { type: 'sphere', centerM: [0, 0, 0], radiusM: 50 };
const INNER = { type: 'sphere', centerM: [0, 0, 0], radiusM: 10 };

function party(): { signer: Signer; did: string; key: crypto.KeyObject } {
  const seed = crypto.randomBytes(32);
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
  const priv = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  const pubJwk = crypto.createPublicKey(priv).export({ format: 'jwk' }) as { x: string };
  const did = 'did:key:' + encodeEd25519Public(new Uint8Array(Buffer.from(pubJwk.x, 'base64url')));
  const jwk = JSON.stringify({ kty: 'OKP', crv: 'Ed25519', x: pubJwk.x, d: seed.toString('base64url') });
  return { signer: new Signer({ privateKey: jwk, did }), did, key: crypto.createPublicKey(priv) };
}

describe('the typed action check (shared vector)', () => {
  for (const c of VECTOR.typedActions as Obj[]) {
    it(c.name, () => {
      const a = c.action as Obj;
      const action: Obj = {};
      for (const k of ['forceN', 'speedMps', 'nearHumans', 'zone', 'timeHm']) {
        if (k in a) action[k] = a[k];
      }
      expect(checkPhysicalAction(c.scope, action)).toEqual(c.expect);
    });
  }
});

describe('an unsaid person near counts as near', () => {
  it('the collector counts an unsaid sample against the near-human cap', () => {
    const collector = new MotionCollector(NEAR_ONLY);
    collector.record({ speedMps: 3 });
    const d = collector.digest();
    expect(d.breachCount).toBe(1);
    expect(d.withinEnvelope).toBe(false);
    expect(d.maxSpeedNearHumansMps).toBe(3);
    expect(collector.snapshotSamples()[0].nearHumans).toBeUndefined();
  });

  it('the collector matches the core collector and the check', () => {
    const collector = new MotionCollector(NEAR_ONLY);
    collector.record({ speedMps: 3 });
    collector.record({ speedMps: 3, nearHumans: false });
    const core = rcall('motion_digest', {
      params: { scope: NEAR_ONLY, samples: [{ speedMps: 3 }, { speedMps: 3, nearHumans: false }] },
    });
    expect(collector.digest()).toEqual(core);
    expect(checkPhysicalAction(NEAR_ONLY, { speedMps: 3 }).ok).toBe(false);
    expect(checkPhysicalAction(NEAR_ONLY, { speedMps: 3, nearHumans: false }).ok).toBe(true);
  });
});

describe('a scope member that is undefined is never dropped', () => {
  it('an undefined cap is malformed, the same as a null one in Python', () => {
    const scope = { maxForceN: undefined, allowedZones: ['a'] } as Obj;
    expect(scopeProblems(scope)).toEqual(['scope_malformed: maxForceN is not a finite non-negative number']);
    expect(checkPhysicalAction(scope, { forceN: 999, zone: 'a', nearHumans: false }).ok).toBe(false);
  });

  it('an undefined unknown member is an unknown member', () => {
    const scope = { maxForceN: 100, maxForceNN: undefined } as Obj;
    expect(scopeProblems(scope)).toEqual(['scope_malformed: unknown member "maxForceNN"']);
    expect(checkPhysicalAction(scope, { forceN: 1 }).ok).toBe(false);
  });

  it('attenuation refuses a scope with an undefined member', () => {
    expect(attenuates({ maxForceN: 10 }, { maxForceN: 5 })).toBe(true);
    expect(attenuates({ maxForceN: 10 }, { maxForceN: 5, maxSpeedMps: undefined } as Obj)).toBe(false);
    expect(attenuates({ maxForceN: 10, allowedZones: undefined } as Obj, { maxForceN: 5 })).toBe(false);
  });

  it('a lease or geoscoped grant with an undefined member is refused', async () => {
    const { signer } = party();
    await expect(
      buildDelegationLease(signer, {
        robotDid: 'did:web:r',
        leaseId: 'l-1',
        scope: { maxForceN: 10, maxForcN: undefined } as Obj,
        validSeconds: 600,
      })
    ).rejects.toThrow(/maxForcN/);
    await expect(
      dtn.buildGeoscopedGrant(signer, {
        holderDid: 'did:web:r',
        grantId: 'g-1',
        region: SPHERE,
        physicalScope: { maxForceN: undefined } as Obj,
        validSeconds: 600,
      })
    ).rejects.toThrow(/maxForceN/);
  });
});

describe('a digest says checked only for a scope it could read', () => {
  for (const scope of [{ maxForceNN: 1 }, {}, { maxForceN: '20' }] as Obj[]) {
    it(`an unreadable scope ${JSON.stringify(scope)} is not checked`, () => {
      expect(new MotionCollector(scope).digest().scopeChecked).toBe(false);
    });
  }
  it('a readable scope is checked', () => {
    expect(new MotionCollector({ maxForceN: 20 }).digest().scopeChecked).toBe(true);
  });
});

describe('a scope credential verifies through one core call', () => {
  it('gives the scope, and nothing for a wrong key, tamper or robot', async () => {
    const a = party();
    const other = party();
    const cred = await buildPhysicalScopeCredential(a.signer, {
      subjectDid: 'did:web:robot.example.com',
      maxForceN: 20,
      validSeconds: 600,
    });
    const keys = { [a.did]: a.key };
    expect(verifyPhysicalScopeCredential(cred, keys, { subjectDid: 'did:web:robot.example.com' })).toEqual({
      ok: true,
      scope: { maxForceN: 20 },
    });
    expect(verifyPhysicalScopeCredential(cred, { [a.did]: other.key }).ok).toBe(false);
    expect(verifyPhysicalScopeCredential(cred, keys, { subjectDid: 'did:web:other.example.com' }).ok).toBe(false);
    const bad = JSON.parse(JSON.stringify(cred));
    bad.credentialSubject.physicalScope.maxForceN = 1000;
    expect(verifyPhysicalScopeCredential(bad, keys).ok).toBe(false);
  });
});

describe('a geoscoped sub-grant is checked against its signed parent', () => {
  it('keeps the parent id, window, region and limits', async () => {
    const a = party();
    const keys = { [a.did]: a.key };
    const grant = (grantId: string, opts: Obj = {}) =>
      dtn.buildGeoscopedGrant(a.signer, {
        holderDid: 'did:web:r',
        grantId,
        region: INNER,
        physicalScope: { maxForceN: 5 },
        parentGrantId: 'g-parent',
        validSeconds: 600,
        ...opts,
      });
    const parent = await grant('g-parent', { region: SPHERE, physicalScope: { maxForceN: 10 }, parentGrantId: undefined });
    expect(dtn.verifyGeoscopedSubGrant(await grant('g-1'), keys, parent)?.grantId).toBe('g-1');
    expect(dtn.verifyGeoscopedSubGrant(await grant('g-2', { validSeconds: 30 * 24 * 3600 }), keys, parent)).toBeUndefined();
    expect(dtn.verifyGeoscopedSubGrant(await grant('g-3', { parentGrantId: 'OTHER' }), keys, parent)).toBeUndefined();
    expect(dtn.verifyGeoscopedSubGrant(await grant('g-4', { parentGrantId: undefined }), keys, parent)).toBeUndefined();
    expect(dtn.verifyGeoscopedSubGrant(await grant('g-5'), keys, parent.credentialSubject)).toBeUndefined();
  });
});
