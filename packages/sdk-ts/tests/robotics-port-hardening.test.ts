/**
 * Robotics verifier hardening (TypeScript): caps must be finite numbers, a
 * malformed scope field is a violation, validity windows must parse strictly,
 * an access grant needs at least one operation, and a wear level must be a real
 * number from 0 to 1. Also covers the shared-vector cases every language runs:
 * the expired lease refused with no clock, and the quorum whose malformed
 * approvals are skipped.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import {
  Signer,
  generateIdentity,
  verifyDelegationLease,
  verifyActionAuthorization,
  verifyAccessGrant,
  verifyConsentToken,
  checkPhysicalAction,
  attenuates,
  attenuateForWear,
} from '../src';
import { nowNs, timeNs, verifyRoboticsCredential } from '../src/robotics/verify';
import { kd } from './robotics-test-keys';

const VECTOR = JSON.parse(
  fs.readFileSync(path.join(__dirname, '../../../test-vectors/robotics/vector.json'), 'utf8')
);

function publicKeyFromJwk(jwk: unknown): crypto.KeyObject {
  return crypto.createPublicKey({ key: jwk as crypto.JsonWebKey, format: 'jwk' });
}

async function newSigner(did: string) {
  const keys = await generateIdentity('example.com');
  const signer = new Signer({ privateKey: keys.privateKeyJwk, did });
  const pub = publicKeyFromJwk(JSON.parse(keys.publicKeyJwk));
  return { signer, pub };
}

describe('shared vector: clock and quorum', () => {
  it('refuses the expired lease when no clock is passed', () => {
    const pub = publicKeyFromJwk(VECTOR.robot_public_key_jwk);
    const lease = VECTOR.delegation_lease_expired_credential;
    expect(verifyDelegationLease(lease, kd(lease, pub), { expectedRobot: (lease.credentialSubject as any).id }).ok).toBe(false);
    expect(verifyDelegationLease(lease, kd(lease, pub), { expectedRobot: (lease.credentialSubject as any).id, now: new Date('2026-01-01T00:30:00Z') }).ok).toBe(
      true
    );
  });

  it('skips malformed approvals and still authorizes', () => {
    const [ok, who] = verifyActionAuthorization(VECTOR.quorum_approvals_with_malformed, {
      requirePostQuantum: false,
      now: VECTOR.quorum_now,
      actionId: VECTOR.quorum_action_id,
      robotDid: 'did:web:robot.example.com',
      approverKeys: Object.fromEntries(
        Object.entries(VECTOR.quorum_approver_keys).map(([did, jwk]) => [
          did,
          publicKeyFromJwk(jwk),
        ])
      ),
      threshold: 2,
    });
    expect(ok).toBe(VECTOR.expected_quorum_with_malformed.authorized);
    expect(who).toEqual(VECTOR.expected_quorum_with_malformed.approvers);
  });
});

describe('physical caps must be finite numbers', () => {
  const parent = { maxForceN: 80, maxSpeedMps: 1.5, maxSpeedNearHumansMps: 0.25 };

  it.each([['unlimited'], [[]], [null], [NaN], [Infinity], [true], ['50']])(
    'a child maxForceN of %s does not attenuate',
    (bad) => {
      expect(attenuates(parent, { ...parent, maxForceN: bad })).toBe(false);
      expect(attenuates(parent, { ...parent, maxSpeedMps: bad })).toBe(false);
    }
  );

  it.each([['unlimited'], [[]], [null], [NaN], [true]])(
    'a scope maxForceN of %s never allows 5000 N',
    (bad) => {
      expect(checkPhysicalAction({ maxForceN: bad }, { forceN: 5000 }).ok).toBe(false);
      expect(
        checkPhysicalAction({ maxSpeedNearHumansMps: bad }, { speedMps: 9, nearHumans: true }).ok
      ).toBe(false);
    }
  );

  it('a malformed parent cap refuses instead of being skipped', () => {
    expect(attenuates({ maxForceN: '80' }, { maxForceN: 50 })).toBe(false);
  });
});

describe('zones and windows must be well formed', () => {
  const parent = {
    allowedZones: ['A', 'B'],
    shiftWindows: [{ start: '08:00', end: '18:00' }],
  };
  const good = { allowedZones: ['A'], shiftWindows: [{ start: '09:00', end: '17:00' }] };

  it('a well-formed child attenuates', () => {
    expect(attenuates(parent, good)).toBe(true);
  });

  it.each([
    ['allowedZones', 'A'],
    ['allowedZones', { A: true }],
    ['allowedZones', ['A', 7]],
    ['shiftWindows', '00:00-23:59'],
    ['shiftWindows', { start: '00:00' }],
    ['shiftWindows', [{ start: 0, end: '23:59' }]],
    ['shiftWindows', ['08:00']],
  ])('a child %s of %s is refused without throwing', (key, bad) => {
    expect(attenuates(parent, { ...good, [key]: bad })).toBe(false);
  });

  it.each([['A'], [{ A: true }], [7]])('scope allowedZones %s is a violation', (bad) => {
    expect(checkPhysicalAction({ allowedZones: bad }, { zone: 'A' }).ok).toBe(false);
  });

  it.each([['08:00-18:00'], [{ start: '08:00', end: '18:00' }], [[{ start: 800 }]]])(
    'scope shiftWindows %s is a violation',
    (bad) => {
      expect(checkPhysicalAction({ shiftWindows: bad }, { timeHm: '23:00' }).ok).toBe(false);
    }
  );
});

describe('validity windows parse strictly', () => {
  it.each([
    '2026-02-30T00:00:00Z',
    '2026-02-29T00:00:00Z',
    '2026-13-01T00:00:00Z',
    '2026-06-01T24:00:00Z',
    '2026-06-01T23:59:60Z',
    '2026-06-01T23:60:00Z',
    '2026-06-01t00:00:00z',
    '0000-01-01T00:00:00Z',
  ])('refuses %s', (s) => {
    expect(timeNs(s)).toBeNull();
  });

  it('accepts real instants, including a leap day', () => {
    expect(timeNs('2028-02-29T23:59:59Z')).toBe(BigInt(Date.parse('2028-02-29T23:59:59Z')) * 1_000_000n);
    expect(timeNs('0099-01-01T00:00:00Z')).toBe(BigInt(Date.parse('0099-01-01T00:00:00Z')) * 1_000_000n);
  });

  it.each([
    ['validFrom', 5],
    ['validFrom', null],
    ['validUntil', ['2099-01-01T00:00:00Z']],
    ['validUntil', ''],
    ['validUntil', 'not-a-date'],
  ])('a %s of %s makes the window invalid', async (key, bad) => {
    const did = 'did:web:robot.example.com';
    const { signer, pub } = await newSigner(did);
    const cred = await signer.attachProof({
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      type: ['VerifiableCredential', 'X'],
      issuer: did,
      validFrom: '2026-01-01T00:00:00Z',
      validUntil: '2026-01-01T01:00:00Z',
      credentialSubject: { id: did },
      [key]: bad,
    });
    const r = verifyRoboticsCredential(cred, { [did]: pub }, 'X', { window: 'if_present', now: '2026-01-01T00:30:00Z' });
    expect(r.ok).toBe(false);
  });

  it('an invalid clock is never inside a window', () => {
    expect(() => nowNs(new Date('garbage'))).toThrow();
  });

  it('a lease ending on a rolled-over date is refused', async () => {
    const { signer, pub } = await newSigner('did:web:robot.example.com');
    const lease = await signer.attachProof({
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      type: ['VerifiableCredential', 'DelegationLeaseCredential'],
      issuer: 'did:web:robot.example.com',
      validFrom: '2026-02-01T00:00:00Z',
      validUntil: '2026-02-30T00:00:00Z',
      credentialSubject: { id: 'did:web:robot.example.com', leaseId: 'l', physicalScope: {} },
    });
    const now = new Date('2026-03-01T12:00:00Z');
    expect(verifyDelegationLease(lease, kd(lease, pub), { expectedRobot: (lease.credentialSubject as any).id, now }).ok).toBe(false);
  });

  it('an access grant or consent token with an unparseable end is refused', async () => {
    const { signer, pub } = await newSigner('did:web:operator.example.com');
    const now = new Date('2026-08-01T00:00:00Z');
    for (const validUntil of ['2026-06-01t00:00:00z', 'not-a-date', 1780000000]) {
      const grant = await signer.attachProof({
        '@context': ['https://www.w3.org/ns/credentials/v2'],
        type: ['VerifiableCredential', 'InfrastructureAccessGrant'],
        issuer: 'did:web:operator.example.com',
        validFrom: '2026-06-01T00:00:00Z',
        validUntil,
        credentialSubject: { id: 'did:web:robot.example.com', resource: 'door', operations: ['open'] },
      });
      expect(verifyAccessGrant(grant, kd(grant, pub), { now }).ok).toBe(false);
      const token = await signer.attachProof({
        '@context': ['https://www.w3.org/ns/credentials/v2'],
        type: ['VerifiableCredential', 'BystanderConsentToken'],
        issuer: 'did:web:operator.example.com',
        validFrom: '2026-06-01T00:00:00Z',
        validUntil,
        credentialSubject: {
          id: 'did:web:operator.example.com',
          captureHash: 'uHASH',
          robotDid: 'did:web:robot.example.com',
        },
      });
      expect(
        verifyConsentToken(token, kd(token, pub), {
          captureHash: 'uHASH',
          robotDid: 'did:web:robot.example.com',
          now,
        }).ok
      ).toBe(false);
    }
  });

  it('an access grant with no operations is refused', async () => {
    const { signer, pub } = await newSigner('did:web:operator.example.com');
    const grant = await signer.attachProof({
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      type: ['VerifiableCredential', 'InfrastructureAccessGrant'],
      issuer: 'did:web:operator.example.com',
      validFrom: '2026-06-01T00:00:00Z',
      credentialSubject: { id: 'did:web:robot.example.com', resource: 'door', operations: [] },
    });
    expect(verifyAccessGrant(grant, kd(grant, pub), { now: new Date('2026-06-02T00:00:00Z') }).ok).toBe(false);
  });
});

describe('wear level must be a real number from 0 to 1', () => {
  it.each([['0.5'], [null], [undefined], [NaN], [-0.1], [1.5]])('refuses %s', (bad) => {
    expect(() => attenuateForWear({ maxForceN: 80 }, bad as unknown as number)).toThrow();
  });

  it('accepts 0.5', () => {
    expect(attenuateForWear({ maxForceN: 80 }, 0.5).maxForceN).toBe(40);
  });
});
