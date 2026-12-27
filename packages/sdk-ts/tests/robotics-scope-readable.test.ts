/**
 * A robot scope the checks cannot read in full never allows a motion.
 * Mirrors tests/test_robot_scope_readable.py.
 *
 * The four cases first (a real scope, misspelt limits, an empty scope, a
 * signed credential handed in where the scope goes), then every case of
 * test-vectors/robotics/scope_vector.json through the generic robotics call.
 */

import * as fs from 'fs';
import * as path from 'path';

import { describe, it, expect } from 'vitest';

import { checkPhysicalAction, scopeProblems, attenuates } from '../src/robotics/capability';
import { checkInDomain, handoverInEnvelope } from '../src/robotics/domain';
import { rcall } from '../src/robotics/core-bridge';

type Obj = Record<string, any>;

const VECTOR = JSON.parse(
  fs.readFileSync(path.join(__dirname, '../../../test-vectors/robotics/scope_vector.json'), 'utf-8')
) as Obj;

const SCOPE = { maxForceN: 20, maxSpeedMps: 0.5, maxSpeedNearHumansMps: 0.25 };
const FAST = { forceN: 80, speedMps: 2.0, nearHumans: true };
const GENTLE = { forceN: 10, speedMps: 0.2, nearHumans: true };

describe('a robot scope the checks cannot read never allows a motion', () => {
  it('a real scope refuses a fast motion with two reasons', () => {
    const r = checkPhysicalAction(SCOPE, FAST);
    expect(r.ok).toBe(false);
    expect(r.reasons).toHaveLength(2);
    expect(r.reasons[0]).toMatch(/^force_exceeded/);
    expect(r.reasons[1]).toMatch(/^near_humans speed_exceeded/);
    expect(checkPhysicalAction(SCOPE, GENTLE).ok).toBe(true);
  });

  it('misspelt limits are refused', () => {
    const r = checkPhysicalAction({ maxForceNN: 20, maxSpeedMsp: 0.5 }, FAST);
    expect(r.ok).toBe(false);
    expect(r.reasons).toEqual([
      'scope_malformed: unknown member "maxForceNN"',
      'scope_malformed: unknown member "maxSpeedMsp"',
      'scope_malformed: the scope sets no limit',
    ]);
    expect(checkPhysicalAction({ ...SCOPE, maxSpeedNearHuman: 0.1 }, GENTLE).ok).toBe(false);
  });

  it('an empty scope is refused', () => {
    const r = checkPhysicalAction({}, GENTLE);
    expect(r.ok).toBe(false);
    expect(r.reasons).toEqual(['scope_malformed: the scope sets no limit']);
  });

  it('a signed credential in place of a scope is refused', () => {
    const cred = {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      type: ['VerifiableCredential', 'PhysicalCapabilityScope'],
      issuer: 'did:web:authority.example.com',
      credentialSubject: { id: 'did:web:robot.example.com', physicalScope: SCOPE },
      proof: { type: 'DataIntegrityProof' },
    };
    const r = checkPhysicalAction(cred, GENTLE);
    expect(r.ok).toBe(false);
    expect(r.reasons).toContain('scope_malformed: unknown member "credentialSubject"');
    expect(checkPhysicalAction(cred.credentialSubject.physicalScope, GENTLE).ok).toBe(true);
  });

  it('anything but a plain object is refused', () => {
    for (const v of [[], [SCOPE], 'maxForceN', 20, null]) {
      const r = checkPhysicalAction(v as any, GENTLE);
      expect(r.ok).toBe(false);
      expect(r.reasons).toEqual(['scope_malformed: not an object']);
    }
    expect(scopeProblems(SCOPE)).toEqual([]);
  });

  it('the other checks read the scope the same way', () => {
    expect(attenuates(SCOPE, { ...SCOPE, maxForceNX: 1 })).toBe(false);
    expect(attenuates({}, SCOPE)).toBe(false);
    expect(handoverInEnvelope(5, 0.1, {})).toBe(false);
    expect(handoverInEnvelope(5, 0.1, { allowedZones: ['a'] })).toBe(false);
    expect(handoverInEnvelope(5, 0.1, SCOPE)).toBe(true);
    expect(checkInDomain({}, {}).ok).toBe(false);
  });
});

describe('scope vector (shared with every language)', () => {
  const cases = VECTOR.cases as Obj[];
  it('is big enough', () => {
    expect(cases.length).toBeGreaterThanOrEqual(60);
  });
  for (const c of cases) {
    it(c.name, () => {
      if (c.error) {
        expect(() => rcall(c.fn, c.request)).toThrow();
      } else {
        expect(rcall(c.fn, c.request)).toEqual(c.expect);
      }
    });
  }
});
