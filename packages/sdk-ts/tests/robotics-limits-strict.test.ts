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
import { buildHumanHandover, handoverInEnvelope, verifyHumanHandover } from '../src/robotics/domain';
import { RoboticsError } from '../src/robotics/identity';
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
    // One start for the parent and every child, so a second that ticks over
    // between two grants never puts a child's end past its parent's.
    const start = new Date();
    const grant = (grantId: string, opts: Obj = {}) =>
      dtn.buildGeoscopedGrant(a.signer, {
        holderDid: 'did:web:r',
        grantId,
        region: INNER,
        physicalScope: { maxForceN: 5 },
        parentGrantId: 'g-parent',
        validSeconds: 600,
        validFrom: start,
        ...opts,
      });
    const parent = await grant('g-parent', {
      region: SPHERE,
      physicalScope: { maxForceN: 10 },
      parentGrantId: undefined,
      validSeconds: 600,
    });
    expect(dtn.verifyGeoscopedSubGrant(await grant('g-1'), parent, { rootKeys: keys })?.grantId).toBe('g-1');
    expect(dtn.verifyGeoscopedSubGrant(await grant('g-2', { validSeconds: 30 * 24 * 3600 }), parent, { rootKeys: keys })).toBeUndefined();
    expect(dtn.verifyGeoscopedSubGrant(await grant('g-3', { parentGrantId: 'OTHER' }), parent, { rootKeys: keys })).toBeUndefined();
    expect(dtn.verifyGeoscopedSubGrant(await grant('g-4', { parentGrantId: undefined }), parent, { rootKeys: keys })).toBeUndefined();
    expect(dtn.verifyGeoscopedSubGrant(await grant('g-5'), parent.credentialSubject, { rootKeys: keys })).toBeUndefined();
  });
});

describe('every scope sent to the core keeps its undefined members', () => {
  const HANDOVER = { maxForceN: 10, maxSpeedNearHumansMps: 0.2 };

  it('the handover envelope refuses a scope with an undefined cap', () => {
    expect(handoverInEnvelope(5, 0.1, HANDOVER)).toBe(true);
    expect(handoverInEnvelope(5, 0.1, { ...HANDOVER, maxSpeedMps: undefined })).toBe(false);
  });

  it('a handover built against such a scope is not inside the envelope', async () => {
    const robot = party();
    const build = (scope: Obj) =>
      buildHumanHandover(robot.signer, { recipient: 'did:web:p', objectId: 'cup', forceN: 5, speedMps: 0.1, scope });
    expect(((await build(HANDOVER)).credentialSubject as Obj).inEnvelope).toBe(true);
    expect(((await build({ ...HANDOVER, maxSpeedMps: undefined })).credentialSubject as Obj).inEnvelope).toBe(false);
    const good = await build(HANDOVER);
    const keys = { [robot.did]: robot.key };
    expect(verifyHumanHandover(good, keys, { scope: HANDOVER }).ok).toBe(true);
    expect(verifyHumanHandover(good, keys, { scope: { ...HANDOVER, maxSpeedMps: undefined } }).ok).toBe(false);
  });

  it('an autonomy schedule step with an undefined cap allows nothing', () => {
    const step = (physicalScope: Obj) => ({ steps: [{ maxStalenessEpochs: 0, physicalScope }] });
    expect(dtn.autonomyPermits(step({ maxForceN: 10 }), 0, { forceN: 5 })).toBe(true);
    expect(dtn.autonomyPermits(step({ maxForceN: 10, maxSpeedMps: undefined }), 0, { forceN: 5 })).toBe(false);
    expect(dtn.selectEnvelope(step({ maxForceN: 10 }), 0)).toEqual({ maxForceN: 10 });
    expect(dtn.selectEnvelope(step({ maxForceN: 10, maxSpeedMps: undefined }), 0)).toBeUndefined();
    expect(dtn.scheduleProblem([{ maxStalenessEpochs: 0, physicalScope: { maxForceN: 10, maxSpeedMps: undefined } }])).not.toBeNull();
    expect(dtn.scheduleProblem([{ maxStalenessEpochs: 0, physicalScope: { maxForceN: 10 }, note: undefined }])).not.toBeNull();
  });

  it('a geoscope subject with an undefined cap permits nothing', () => {
    const subject = (physicalScope: Obj) => ({ id: 'did:web:r', region: SPHERE, physicalScope });
    expect(dtn.geoscopePermits(subject({ maxForceN: 10 }), [0, 0, 0])).toBe(true);
    expect(dtn.geoscopePermits(subject({ maxForceN: 10, maxSpeedMps: undefined }), [0, 0, 0])).toBe(false);
  });

  it('a value nested too deep permits nothing', () => {
    let deep: Obj = {};
    for (let i = 0; i < 100; i++) deep = { n: deep };
    expect(dtn.geoscopePermits(deep, [0, 0, 0])).toBe(false);
  });
});

describe('only the parent holder or issuer can sign a sub-grant', () => {
  it('a third key in the key map cannot', async () => {
    const auth = party();
    const holder = party();
    const mallory = party();
    const keys = { [auth.did]: auth.key, [holder.did]: holder.key, [mallory.did]: mallory.key };
    // Only the authority may issue a root grant; the did:key holder needs no key entry.
    const roots = { [auth.did]: auth.key };
    const parent = await dtn.buildGeoscopedGrant(auth.signer, {
      holderDid: holder.did,
      grantId: 'g1',
      region: SPHERE,
      physicalScope: { maxForceN: 10 },
      validSeconds: 600,
    });
    const sub = (who: { signer: Signer }, holderDid: string) =>
      dtn.buildGeoscopedGrant(who.signer, {
        holderDid,
        grantId: 'g2',
        region: INNER,
        physicalScope: { maxForceN: 5 },
        parentGrantId: 'g1',
        validSeconds: 300,
      });
    expect(dtn.verifyGeoscopedSubGrant(await sub(holder, 'did:web:helper'), parent, { rootKeys: roots })?.id).toBe('did:web:helper');
    expect(dtn.verifyGeoscopedSubGrant(await sub(auth, holder.did), parent, { rootKeys: roots })?.id).toBe(holder.did);
    const forged = await sub(mallory, mallory.did);
    expect(dtn.verifyGeoscopedSubGrant(forged, parent, { rootKeys: roots })).toBeUndefined();
    expect(dtn.verifyGeoscopedGrant(forged, keys)).toBeDefined();
    expect(dtn.verifyGeoscopedSubGrant(await sub(mallory, holder.did), parent, { rootKeys: roots })).toBeUndefined();
  });
});

describe('a re-issue compares values as JSON values', () => {
  const base = { type: ['VerifiableCredential', 'X'], issuer: 'did:web:a', validUntil: '2026-02-01T00:00:00Z' };
  const original = { ...base, credentialSubject: { id: 'did:web:r', tier: 1, ops: ['a', 'b'] } };
  it('true never stands in for 1', () => {
    expect(dtn.preservesOrNarrows(original, { ...base, credentialSubject: { id: 'did:web:r', tier: 1, ops: ['a'] } })).toBe(true);
    expect(dtn.preservesOrNarrows(original, { ...base, credentialSubject: { id: 'did:web:r', tier: true, ops: ['a'] } })).toBe(false);
  });
});

describe('the collector digest is the core digest', () => {
  const samples: Obj[] = [
    { forceN: 5, speedMps: 0.2, nearHumans: true, zone: 'a' },
    { forceN: 30, speedMps: 0.5, zone: 'b' },
    { speedMps: 0.8, nearHumans: false, zone: 'a', timeHm: '10:00' },
    {},
  ];
  const scopes: Array<Obj | undefined> = [
    undefined,
    { maxForceN: 20, maxSpeedMps: 1, maxSpeedNearHumansMps: 0.25, allowedZones: ['a'] },
    { maxForceNN: 20 },
    {},
  ];
  for (const scope of scopes) {
    it(`matches for scope ${JSON.stringify(scope)}`, () => {
      const c = new MotionCollector(scope);
      for (const s of samples) c.record(s);
      expect(c.digest()).toEqual(rcall('motion_digest', { params: { scope: scope ?? null, samples } }));
      c.reset();
      expect(c.digest()).toEqual(rcall('motion_digest', { params: { scope: scope ?? null, samples: [] } }));
    });
  }

  it('a scope with an undefined cap or no JSON form is not checked', () => {
    for (const scope of [{ maxForceN: 20, maxSpeedMps: undefined }, { maxForceN: NaN }] as Obj[]) {
      const c = new MotionCollector(scope);
      c.record({ forceN: 1 });
      const d = c.digest();
      expect(d.scopeChecked).toBe(false);
      expect(d.breachCount).toBe(1);
    }
  });

  it('a long interval still gives the core digest', () => {
    const c = new MotionCollector({ maxForceN: 20, maxSpeedMps: 1, allowedZones: ['a'] });
    for (let i = 0; i < 30000; i++) c.record({ forceN: 5, speedMps: 0.5, nearHumans: false, zone: 'a' });
    c.record({ forceN: 50, speedMps: 0.5, nearHumans: false, zone: 'b' });
    const d = c.digest();
    expect(d.samples).toBe(30001);
    expect(d.breachCount).toBe(1);
    expect(d.zoneBreaches).toBe(1);
    expect(d.maxForceN).toBe(50);
    expect(d.scopeChecked).toBe(true);
  });

  it('a malformed sample is refused', () => {
    const c = new MotionCollector({ maxForceN: 20 });
    for (const bad of [{ nearHumans: 'yes' }, { zone: 7 }, { timeHm: 1000 }, { forceN: Infinity }, { speedMps: -1 }] as Obj[]) {
      expect(() => c.record(bad)).toThrow(RoboticsError);
    }
    expect(c.digest().samples).toBe(0);
  });
});
