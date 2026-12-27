/**
 * Robot limits: each part of a check has one job, and nothing is read past.
 * Mirrors tests/test_robot_scope_round4.py.
 *
 * Every robotics request sends an undefined member inside an argument as
 * null, for any object (a class instance too), so a cap set to undefined is
 * refused the way Python's None is. A sub-grant is checked with root keys and
 * holder keys kept apart. A motion collector given null as its scope counts
 * every sample as a breach, and a sample with nearHumans null is checked as
 * near a person.
 */

import * as crypto from 'crypto';

import { describe, it, expect } from 'vitest';

import { Signer, encodeEd25519Public } from '../src';
import { checkPhysicalAction, scopeProblems } from '../src/robotics/capability';
import { rcall } from '../src/robotics/core-bridge';
import { buildOddConformance, checkInDomain } from '../src/robotics/domain';
import { MotionCollector } from '../src/robotics/liveness';
import * as dtn from '../src/robotics/dtn';

type Obj = Record<string, any>;

function party(): { signer: Signer; did: string; key: crypto.KeyObject } {
  const seed = crypto.randomBytes(32);
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
  const priv = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  const pubJwk = crypto.createPublicKey(priv).export({ format: 'jwk' }) as { x: string };
  const did = 'did:key:' + encodeEd25519Public(new Uint8Array(Buffer.from(pubJwk.x, 'base64url')));
  const jwk = JSON.stringify({ kty: 'OKP', crv: 'Ed25519', x: pubJwk.x, d: seed.toString('base64url') });
  return { signer: new Signer({ privateKey: jwk, did }), did, key: crypto.createPublicKey(priv) };
}

class Sc {
  maxForceN: number | undefined = undefined;
  maxSpeedMps = 0.5;
}

describe('an undefined cap is refused, in any object', () => {
  it('a class-instance scope with an undefined cap is refused', () => {
    const action = { forceN: 100, speedMps: 0.1, nearHumans: false };
    expect(checkPhysicalAction({ maxForceN: undefined, maxSpeedMps: 0.5 } as Obj, action).ok).toBe(false);
    const r = checkPhysicalAction(new Sc() as unknown as Obj, action);
    expect(r.ok).toBe(false);
    expect(r.reasons.join(' ')).toContain('maxForceN');
    expect(scopeProblems(new Sc())).not.toEqual([]);
  });

  it('a motion collector with a class-instance scope counts the breach', () => {
    const c = new MotionCollector(new Sc() as unknown as Obj);
    c.record({ forceN: 100, speedMps: 0.1, nearHumans: false });
    const d = c.digest();
    expect(d.breachCount).toBe(1);
    expect(d.scopeChecked).toBe(false);
  });

  it('checkInDomain reads an undefined cap the way Python reads None', () => {
    const observed = { speedMps: 99, zones: ['A'] };
    const asNull = checkInDomain({ maxSpeedMps: null, allowedZones: ['A'] }, observed);
    const asUndefined = checkInDomain({ maxSpeedMps: undefined, allowedZones: ['A'] }, observed);
    expect(asNull.ok).toBe(false);
    expect(asUndefined).toEqual(asNull);
    expect(asUndefined.reasons).toContain('domain_malformed: maxSpeedMps');
  });

  it('kinematicallyReachable refuses an envelope with an undefined cap', () => {
    expect(() => dtn.kinematicallyReachable([0, 0, 0], [1e6, 0, 0], 1, { maxSpeedMps: undefined, maxDeltaVMps: 1e9 })).toThrow(
      /maxSpeedMps/
    );
    expect(() => dtn.kinematicallyReachable([0, 0, 0], [50, 0, 0], 10, { maxSpeedMps: 10, maxDeltaVMps: undefined })).toThrow(
      /maxDeltaVMps/
    );
    expect(dtn.kinematicallyReachable([0, 0, 0], [50, 0, 0], 10, { maxSpeedMps: 10 })).toBe(true);
  });

  it('an ODD attestation built against a domain with an undefined cap is not in domain', async () => {
    const robot = party();
    const build = (domain: Obj) =>
      buildOddConformance(robot.signer, { domain, observed: { maxSpeedMps: 99, zones: ['A'] }, intervalIndex: 0 });
    const good = await build({ maxSpeedMps: 200, allowedZones: ['A'] });
    expect((good.credentialSubject as Obj).inDomain).toBe(true);
    let refused = false;
    try {
      const bad = await build({ maxSpeedMps: undefined, allowedZones: ['A'] });
      refused = (bad.credentialSubject as Obj).inDomain !== true;
    } catch {
      refused = true;
    }
    expect(refused).toBe(true);
  });

  it('a top-level optional argument left undefined is still left out', () => {
    expect(rcall('scope_problems', { params: { scope: { maxForceN: 1 } }, now: undefined })).toEqual([]);
  });
});

describe('the motion collector', () => {
  it('a sample with nearHumans null is checked as near, like checkPhysicalAction', () => {
    const scope = { maxSpeedMps: 5, maxSpeedNearHumansMps: 0.1 };
    const c = new MotionCollector(scope);
    expect(() => c.record({ speedMps: 3, nearHumans: null })).not.toThrow();
    expect(c.digest().breachCount).toBe(1);
    expect(checkPhysicalAction(scope, { speedMps: 3, nearHumans: null } as Obj).ok).toBe(false);
    const said = new MotionCollector(scope);
    said.record({ speedMps: 3, nearHumans: false });
    expect(said.digest().breachCount).toBe(0);
    expect(() => c.record({ speedMps: 1, nearHumans: 'no' as any })).toThrow(/true, false or null/);
  });

  it('a scope given as null counts every sample as a breach; a scope left out does not', () => {
    const nul = new MotionCollector(null);
    nul.record({ speedMps: 9 });
    const d = nul.digest();
    expect(d.breachCount).toBe(1);
    expect(d.withinEnvelope).toBe(false);
    expect(d.scopeChecked).toBe(false);
    const none = new MotionCollector();
    none.record({ speedMps: 9 });
    expect(none.digest().breachCount).toBe(0);
    expect(none.digest().scopeChecked).toBe(false);
  });
});

describe('a sub-grant keeps root keys and holder keys apart', () => {
  const BIG = { type: 'sphere', centerM: [0, 0, 0], radiusM: 100 };
  const SMALL = { type: 'sphere', centerM: [0, 0, 0], radiusM: 50 };
  const HUGE = { type: 'sphere', centerM: [0, 0, 0], radiusM: 1e7 };

  it('the holder cannot mint a root grant of her own', async () => {
    const auth = party();
    const holder = party();
    const roots = { [auth.did]: auth.key };
    const parent = await dtn.buildGeoscopedGrant(auth.signer, {
      holderDid: holder.did,
      grantId: 'g1',
      region: BIG,
      physicalScope: { maxForceN: 50, maxSpeedMps: 2 },
      validSeconds: 3600,
    });
    const grant = (grantId: string, region: Obj, parentGrantId?: string, physicalScope?: Obj) =>
      dtn.buildGeoscopedGrant(holder.signer, {
        holderDid: parentGrantId ? 'did:web:helper' : holder.did,
        grantId,
        region,
        physicalScope,
        parentGrantId,
        validSeconds: 1800,
      });
    const good = await grant('g2', SMALL, 'g1', { maxForceN: 20, maxSpeedMps: 1 });
    expect(dtn.verifyGeoscopedSubGrant(good, parent, { rootKeys: roots })?.id).toBe('did:web:helper');

    const fakeRoot = await grant('g1', HUGE);
    const wide = await grant('g2', HUGE, 'g1');
    expect(dtn.verifyGeoscopedSubGrant(wide, fakeRoot, { rootKeys: roots })).toBeUndefined();
    expect(dtn.verifyGeoscopedSubGrant(wide, fakeRoot, { rootKeys: roots, holderKeys: { [holder.did]: holder.key } })).toBeUndefined();
    expect(dtn.verifyGeoscopedSubGrant(wide, parent, { rootKeys: roots })).toBeUndefined();
    // A grant that names itself as its parent.
    const selfish = await dtn.buildGeoscopedGrant(holder.signer, {
      holderDid: holder.did,
      grantId: 'g1',
      region: HUGE,
      parentGrantId: 'g1',
      validSeconds: 1800,
    });
    expect(dtn.verifyGeoscopedSubGrant(selfish, selfish, { rootKeys: { ...roots, [holder.did]: holder.key } })).toBeUndefined();
    // No root keys gives nothing.
    expect(dtn.verifyGeoscopedSubGrant(good, parent, { rootKeys: undefined as any })).toBeUndefined();
  });
});

describe('a robotics request member a call does not read is refused', () => {
  it('a misspelt pin is an error, never skipped', () => {
    expect(() => rcall('verify_physical_scope_credential', { credential: {}, publicKey: '', subjectDID: 'did:web:x' })).toThrow(
      /subjectDID/
    );
    expect(() => rcall('motion_digest', { params: { scopee: { maxSpeedMps: 1 }, samples: [{ speedMps: 5 }] } })).toThrow(/scopee/);
  });
});
