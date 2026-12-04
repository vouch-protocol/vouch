/**
 * Issuer binding and the rules built on it, in the TypeScript SDK: proofs bound
 * to the issuer DID, self-attestations, head-anchored logs, strict physical
 * limits, lease chains, edge replay rules, and the integrity and schedule
 * chains. The shared binding vector covers the cross-language verdicts; these
 * cases cover what the vector does not reach.
 */

import * as crypto from 'crypto';

import { describe, it, expect } from 'vitest';

import { Signer, generateIdentity } from '../src';
import { buildAccessGrant, verifyAccessGrant, authorizeAccess, buildAccessRequest } from '../src/robotics/access';
import { BlackBoxLog, buildBlackboxHead, openEntry, verifyBlackboxHead } from '../src/robotics/blackbox';
import {
  attenuates,
  buildPhysicalScopeCredential,
  checkPhysicalAction,
  verifyPhysicalScopeCredential,
} from '../src/robotics/capability';
import * as dtn from '../src/robotics/dtn';
import { fusionInputsDigest, verifyFusionInputs } from '../src/robotics/fusion';
import { buildDelegationLease, leasePermits, verifyDelegationLease, verifyLeaseChain } from '../src/robotics/lease';
import { isLive, MotionCollector, validateMotionDigest } from '../src/robotics/liveness';
import { PerceptionLog, buildPerceptionAttestation, hashFrame, verifyPerceptionSegment } from '../src/robotics/perception';
import { buildWearAttestation, verifyWearAttestation, attenuateForWear } from '../src/robotics/wear';
import { anyDid, collectVerified, inputTooLarge, keyFor, strictInt, verifyRoboticsCredential } from '../src/robotics/verify';

const NOW = new Date('2026-01-01T00:30:00Z');

async function party(did: string) {
  const keys = await generateIdentity('example.com');
  const signer = new Signer({ privateKey: keys.privateKeyJwk, did });
  const pub = crypto.createPublicKey({ key: JSON.parse(keys.publicKeyJwk) as crypto.JsonWebKey, format: 'jwk' });
  return { signer, pub, did, keys: { [did]: pub } };
}

describe('issuer binding', () => {
  it('refuses a bare key for did:web, another DID key, and an authentication proof', async () => {
    const op = await party('did:web:operator.example.com');
    const grant = await buildAccessGrant(op.signer, {
      robotDid: 'did:web:r.example.com',
      resource: 'door',
      operations: ['open'],
      validSeconds: 3600,
      grantedAt: NOW,
    });
    expect(verifyAccessGrant(grant, op.keys, { now: NOW }).ok).toBe(true);
    expect(verifyAccessGrant(grant, op.pub, { now: NOW }).ok).toBe(false);
    const relabeled = { ...grant, issuer: 'did:web:someone-else.example.com' };
    expect(verifyAccessGrant(relabeled, anyDid(op.pub), { now: NOW }).ok).toBe(false);
    const purpose = { ...grant, proof: { ...(grant.proof as object), proofPurpose: 'authentication' } };
    expect(verifyRoboticsCredential(purpose, op.keys, 'InfrastructureAccessGrant', { now: NOW }).ok).toBe(false);
  });

  it('never throws on malformed input', () => {
    let deep: Record<string, unknown> = {};
    const root = deep;
    for (let i = 0; i < 200; i++) {
      const next = {};
      deep.x = next;
      deep = next;
    }
    expect(inputTooLarge(root)).toBe('input nests more than 128 levels');
    expect(verifyRoboticsCredential({ type: 'X', issuer: 'did:web:a', credentialSubject: root }, null, null).ok).toBe(false);
    expect(verifyRoboticsCredential('not an object', null, null).ok).toBe(false);
    expect(strictInt(true)).toBeNull();
    expect(strictInt(1.5)).toBeNull();
  });

  it('refuses a self-attestation about another party', async () => {
    const r = await party('did:web:robot.example.com');
    const w = await buildWearAttestation(r.signer, { robotDid: 'did:web:other.example.com', wearLevel: 0.2, validFrom: NOW });
    const relabeled = { ...w, issuer: r.did };
    expect(verifyWearAttestation(relabeled, r.keys, { now: NOW }).ok).toBe(false);
  });
});

describe('logs anchored to a signed head', () => {
  it('binds the black-box entry header and refuses a truncated log', async () => {
    const key = new Uint8Array(32).fill(9);
    const log = new BlackBoxLog(key);
    log.append('start', { v: 'start' }, { timestamp: '2026-01-01T00:00:00Z' });
    log.append('stop', { v: 'stop' }, { timestamp: '2026-01-01T00:00:01Z' });
    const entries = log.entries();
    expect(openEntry(entries[0], key)).toEqual({ v: 'start' });
    expect(() => openEntry({ ...entries[0], event: 'harmless' }, key)).toThrow();
    const r = await party('did:web:robot.example.com');
    const head = await buildBlackboxHead(r.signer, { head: log.head(), entryCount: log.count(), validFrom: NOW });
    expect(verifyBlackboxHead(head, r.keys, entries, { now: NOW }).ok).toBe(true);
    expect(verifyBlackboxHead(head, r.keys, entries.slice(0, 1), { now: NOW }).ok).toBe(false);
  });

  it('anchors a perception segment by head and count', async () => {
    const r = await party('did:web:robot.example.com');
    const plog = new PerceptionLog();
    for (let i = 0; i < 3; i++) plog.record({ sensorId: 'cam', modality: 'camera', frameHash: hashFrame(new Uint8Array([i])) });
    const att = await buildPerceptionAttestation(r.signer, {
      robotDid: r.did,
      sensorId: 'cam',
      modality: 'camera',
      frameHash: hashFrame(new Uint8Array([2])),
      logHead: plog.head(),
      logCount: plog.count(),
      validFrom: NOW,
    });
    expect(verifyPerceptionSegment(plog.entries(), att, r.keys, { now: NOW }).ok).toBe(true);
    expect(verifyPerceptionSegment(plog.entries().slice(0, 2), att, r.keys, { now: NOW }).ok).toBe(false);
  });
});

describe('physical limits', () => {
  it('reads scopes strictly', async () => {
    expect(checkPhysicalAction({ allowedZones: [] }, { zone: 'a' }).ok).toBe(false);
    expect(checkPhysicalAction({ shiftWindows: [] }, { timeHm: '10:00' }).ok).toBe(false);
    expect(checkPhysicalAction({ shiftWindows: [{ start: '9:00', end: '17:00' }] }, { timeHm: '10:00' }).ok).toBe(false);
    expect(checkPhysicalAction({ shiftWindows: [{ start: '17:00', end: '09:00' }] }, { timeHm: '18:00' }).ok).toBe(false);
    expect(checkPhysicalAction({ maxSpeedMps: 0.2, maxSpeedNearHumansMps: 1.0 }, { speedMps: 0.5, nearHumans: true }).ok).toBe(false);
    expect(checkPhysicalAction({ maxForceN: 10 }, { forceN: -1 }).ok).toBe(false);
    expect(checkPhysicalAction({ maxForceN: true }, {}).ok).toBe(false);
    const parent = { maxForceN: 50, allowedZones: ['a', 'b'] };
    expect(attenuates(parent, { maxForceN: 40 })).toBe(false);
    expect(attenuates(parent, { maxForceN: 40, allowedZones: [] })).toBe(false);
    expect(attenuates(parent, { maxForceN: 40, allowedZones: ['a'] })).toBe(true);
    expect(() => attenuateForWear({ maxForceN: '100' }, 0.1)).toThrow();
    const op = await party('did:web:operator.example.com');
    const cred = await buildPhysicalScopeCredential(op.signer, { subjectDid: 'did:web:r.example.com', maxForceN: 10, validFrom: NOW });
    expect(verifyPhysicalScopeCredential(cred, op.keys, { subjectDid: 'did:web:r.example.com', now: NOW }).ok).toBe(true);
    expect(verifyPhysicalScopeCredential(cred, op.keys, { subjectDid: 'did:web:other.example.com', now: NOW }).ok).toBe(false);
  });

  it('verifies a lease chain root to leaf', async () => {
    const auth = await party('did:web:authority.example.com');
    const mid = await party('did:web:mid.example.com');
    const leaf = 'did:web:leaf.example.com';
    const from = new Date(NOW.getTime() - 60_000);
    const root = await buildDelegationLease(auth.signer, { robotDid: mid.did, leaseId: 'l1', scope: { maxForceN: 50 }, validSeconds: 3600, validFrom: from });
    const child = await buildDelegationLease(mid.signer, { robotDid: leaf, leaseId: 'l2', scope: { maxForceN: 20 }, validSeconds: 600, validFrom: from, parentLeaseId: 'l1' });
    const keys = { [auth.did]: auth.pub, [mid.did]: mid.pub };
    const roots = new Set([auth.did]);
    expect(verifyLeaseChain([root, child], keys, { expectedRobot: leaf, rootIssuers: roots, now: NOW }).ok).toBe(true);
    expect(verifyLeaseChain([root, child], keys, { expectedRobot: leaf, rootIssuers: new Set(['did:web:x']), now: NOW }).ok).toBe(false);
    const wide = await buildDelegationLease(mid.signer, { robotDid: leaf, leaseId: 'l3', scope: { maxForceN: 80 }, validSeconds: 600, validFrom: from, parentLeaseId: 'l1' });
    expect(verifyLeaseChain([root, wide], keys, { expectedRobot: leaf, rootIssuers: roots, now: NOW }).ok).toBe(false);
    expect(verifyDelegationLease(child, keys, { expectedRobot: 'did:web:other.example.com', now: NOW }).ok).toBe(false);
    expect(leasePermits(child.credentialSubject as Record<string, unknown>, {}, undefined, { keys: null, now: NOW })).toBe(false);
  });

  it('refuses a replayed or stale access request', async () => {
    const op = await party('did:web:operator.example.com');
    const robot = await party('did:web:robot.example.com');
    const grant = await buildAccessGrant(op.signer, { robotDid: robot.did, resource: 'door', operations: ['open'], validSeconds: 3600, grantedAt: NOW });
    const request = await buildAccessRequest(robot.signer, { robotDid: robot.did, resource: 'door', operation: 'open', requestedAt: NOW });
    const seen = new Set<string>();
    expect(authorizeAccess(grant, request, op.keys, robot.keys, { seenNonces: seen, now: NOW }).ok).toBe(true);
    expect(authorizeAccess(grant, request, op.keys, robot.keys, { seenNonces: seen, now: NOW }).ok).toBe(false);
    const later = new Date(NOW.getTime() + 600_000);
    expect(authorizeAccess(grant, request, op.keys, robot.keys, { seenNonces: new Set(), now: later }).ok).toBe(false);
  });
});

describe('edge replay rules', () => {
  it('binds tokens to their subject and nonce, caps signed geometry, and refuses stale bundles', async () => {
    const relay = await party('did:web:relay.example.com');
    const tok = await dtn.buildFreshnessToken(relay.signer, { subjectDid: 'did:web:r.example.com', epoch: 10, nonce: 'n1' });
    const rr = () => ({ verifierEpoch: 10, expectedNonce: 'n1' });
    expect(dtn.verifyFreshnessToken(tok, relay.keys, { expectedSubject: 'did:web:r.example.com', replay: rr(), now: NOW })).toBeDefined();
    expect(dtn.verifyFreshnessToken(tok, relay.keys, { expectedSubject: 'did:web:thief.example.com', replay: rr(), now: NOW })).toBeUndefined();
    expect(() => dtn.verifyFreshnessToken(tok, relay.keys, { expectedSubject: 'did:web:r.example.com', replay: { verifierEpoch: 10 }, now: NOW })).toThrow();
    const seen = new Set<string>();
    expect(dtn.verifyFreshnessToken(tok, relay.keys, { expectedSubject: 'did:web:r.example.com', replay: { verifierEpoch: 10, seenNonces: seen }, now: NOW })).toBeDefined();
    expect(dtn.verifyFreshnessToken(tok, relay.keys, { expectedSubject: 'did:web:r.example.com', replay: { verifierEpoch: 10, seenNonces: seen }, now: NOW })).toBeUndefined();
    const pres = await dtn.buildPresenceAttestation(relay.signer, { peerDid: 'did:web:p', nonce: 'np', claimedPosition: [100, 0, 0], measuredRangeM: 140, toleranceM: 50 });
    expect(dtn.verifyPresenceAttestation(pres, relay.keys, { verifierPosition: [0, 0, 0], replay: { verifierEpoch: 0, expectedNonce: 'np' }, now: NOW })).toBeUndefined();
    const beam = await dtn.buildBeamPresence(relay.signer, { peerDid: 'did:web:p', nonce: 'nb', pointing: [1, 0, 0], beamwidthRad: Math.PI });
    expect(dtn.verifyBeamPresence(beam, relay.keys, { peerDirection: [0.5, 0.5, 0], replay: { verifierEpoch: 0, expectedNonce: 'nb' }, now: NOW })).toBeUndefined();
    const b = await dtn.bindCredentialToBundle(relay.signer, { bundleId: 'b1', payloadHash: 'sha256:x', intent: {}, epoch: 5, nonce: 'bn' });
    expect(dtn.verifyBundleTrust(b, relay.keys, { payloadHash: 'sha256:x', replay: { verifierEpoch: 5, tier: 'routine', expectedNonce: 'bn' }, now: NOW })).toBeDefined();
    expect(dtn.verifyBundleTrust(b, relay.keys, { payloadHash: 'sha256:x', replay: { verifierEpoch: 500, tier: 'routine', expectedNonce: 'bn' }, now: NOW })).toBeUndefined();
  });

  it('chains integrity attestations, re-validates schedules, and weighs signed renewals', async () => {
    const node = await party('did:web:node.example.com');
    const a1 = await dtn.buildIntegrityRiskAttestation(node.signer, { cumulativeRisk: 0.1, epoch: 1, nonce: 'i1' });
    const a2 = await dtn.buildIntegrityRiskAttestation(node.signer, { cumulativeRisk: 0.2, epoch: 2, nonce: 'i2', prevHash: dtn.integrityAttestationHash(a1) });
    const opts = { verifierEpoch: 2, expectedSubject: node.did, now: NOW };
    expect(dtn.verifyIntegrityChain([a1, a2], node.keys, opts)).toBeDefined();
    const down = await dtn.buildIntegrityRiskAttestation(node.signer, { cumulativeRisk: 0.05, epoch: 2, nonce: 'i3', prevHash: dtn.integrityAttestationHash(a1) });
    expect(dtn.verifyIntegrityChain([a1, down], node.keys, opts)).toBeUndefined();
    expect(dtn.integrityAuthorityLevel(Number.NaN)).toBe(dtn.INTEGRITY_SUSPECT);
    const sched = await dtn.buildAutonomySchedule(node.signer, {
      subjectDid: 'did:web:r.example.com',
      steps: [
        { maxStalenessEpochs: 1, physicalScope: { maxForceN: 50 } },
        { maxStalenessEpochs: 5, physicalScope: { maxForceN: 10 } },
      ],
    });
    const sub = dtn.verifyAutonomySchedule(sched, node.keys, { expectedSubject: 'did:web:r.example.com', now: NOW })!;
    expect(sub).toBeDefined();
    expect(dtn.verifyAutonomySchedule(sched, node.keys, { expectedSubject: 'did:web:other.example.com', now: NOW })).toBeUndefined();
    expect(dtn.selectEnvelope(sub, 9)).toBeUndefined();
    expect(dtn.selectEnvelope(sub, 9, true)).toBeDefined();
    expect(dtn.selectEnvelope(sub, -1, true)).toBeUndefined();
    const dm = await dtn.buildConditionalRevocation(node.signer, { targetCredentialId: 'urn:cred:1', subjectDid: 'did:web:r.example.com', deadlineEpoch: 10 });
    const dmSub = dtn.verifyConditionalRevocation(dm, node.keys, NOW)!;
    const renewal = await dtn.buildRevocationRenewal(node.signer, { targetCredentialId: 'urn:cred:1', subjectDid: 'did:web:r.example.com', renewalEpoch: 12 });
    // Only pairs collectVerified made count; a hand-built pair is ignored.
    const forged = [{ issuer: node.did, subject: renewal.credentialSubject as Record<string, unknown> }];
    expect(dtn.conditionalRevocationActive(dmSub, { currentEpoch: 15, authorityDid: node.did, verifiedRenewals: forged })).toBe(true);
    const pairs = collectVerified([renewal], node.keys, dtn.REVOCATION_RENEWAL_TYPE, NOW);
    expect(dtn.conditionalRevocationActive(dmSub, { currentEpoch: 15, authorityDid: node.did, verifiedRenewals: pairs })).toBe(false);
    expect(dtn.conditionalRevocationActive(dmSub, { currentEpoch: 15, authorityDid: 'did:web:x', verifiedRenewals: pairs })).toBe(true);
    expect(() => dtn.conditionalRevocationActive(dmSub, { currentEpoch: 15, verifiedRenewals: pairs })).toThrow();
  });
});

describe('fusion and liveness', () => {
  it('uses digest v2 by default and fails closed on empty inputs', () => {
    expect(() => fusionInputsDigest(['a\nb'], '1')).toThrow();
    expect(fusionInputsDigest(['a', 'b'])).not.toBe(fusionInputsDigest(['a', 'b'], '1'));
    expect(verifyFusionInputs({ credentialSubject: { inputFrameHashes: [] } }, []).ok).toBe(false);
  });

  it('refuses inconsistent digests and caps the declared cadence', () => {
    expect(() =>
      validateMotionDigest({ samples: 1, maxForceN: 0, maxSpeedMps: 0, maxSpeedNearHumansMps: 0, zoneBreaches: 0, breachCount: 2, withinEnvelope: true })
    ).toThrow();
    expect(() => new MotionCollector().record({ forceN: Number.NaN })).toThrow();
    const hb = {
      validFrom: '2026-01-01T00:00:00Z',
      credentialSubject: {
        intervalSeconds: 1e9,
        motionDigest: { samples: 1, maxForceN: 0, maxSpeedMps: 0, maxSpeedNearHumansMps: 0, zoneBreaches: 0, breachCount: 0, withinEnvelope: true },
      },
    };
    expect(isLive(hb, { now: '2026-01-02T00:00:00Z' })).toBe(false);
    expect(keyFor('did:web:a', new Uint8Array(32))).toBeDefined();
  });
});
