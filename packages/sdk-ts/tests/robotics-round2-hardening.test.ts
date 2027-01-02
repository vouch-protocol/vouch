/**
 * Second hardening round for the robotics SDK. Each test names the finding it
 * covers and fails on the code before this round: the attack succeeded, or the
 * API the fix needs did not exist.
 */

import * as crypto from 'crypto';

import { describe, it, expect } from 'vitest';

import { Signer, encodeEd25519Public } from '../src';
import { authorizeAccess, buildAccessGrant, buildAccessRequest, verifyAccessGrant } from '../src/robotics/access';
import { buildKillswitchCredential, verifyKillswitchCredential } from '../src/robotics/blackbox';
import { buildPhysicalScopeCredential, verifyPhysicalScopeCredential } from '../src/robotics/capability';
import { buildConformanceAttestation, checkConformance, verifyConformanceAttestation } from '../src/robotics/conformance';
import { buildHandoff, buildRelease, verifyHandoffChain } from '../src/robotics/custody';
import {
  buildControlHandoff,
  buildOddCredential,
  buildSwarmMembership,
  checkControlContinuity,
  checkInDomain,
  controllerAt,
  verifyControlChain,
  verifyOddCredential,
  verifySwarmMembership,
} from '../src/robotics/domain';
import * as dtn from '../src/robotics/dtn';
import { TrustPolicy, buildAccept, buildHello, verifyAccept } from '../src/robotics/handshake';
import { buildDelegationLease, leasePermits, verifyDelegationLease } from '../src/robotics/lease';
import { buildOwnershipHead, buildDecommission, buildOwnershipTransfer, verifyOwnershipChain, verifyDecommission } from '../src/robotics/lifecycle';
import { buildActionApproval, verifyActionAuthorization } from '../src/robotics/physical_quorum';
import { collectVerified, pinned, strictInt, verifyRoboticsCredential } from '../src/robotics/verify';

type Obj = Record<string, unknown>;
const ROBOT = 'did:web:robot.example.com';

function dk(): { signer: Signer; did: string; pub: crypto.KeyObject } {
  const seed = crypto.randomBytes(32);
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
  const priv = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  const pubJwk = crypto.createPublicKey(priv).export({ format: 'jwk' }) as { x: string };
  const did = 'did:key:' + encodeEd25519Public(new Uint8Array(Buffer.from(pubJwk.x, 'base64url')));
  const jwk = JSON.stringify({ kty: 'OKP', crv: 'Ed25519', x: pubJwk.x, d: seed.toString('base64url') });
  return { signer: new Signer({ privateKey: jwk, did }), did, pub: crypto.createPublicKey(priv) };
}

async function resign(cred: Obj, signer: Signer): Promise<Obj> {
  const { proof: _p, ...rest } = cred;
  return signer.attachProof(rest);
}

describe('H1: authority credentials need a key source', () => {
  it('refuses a did:key attacker with no keys, unless the trusted set names it', async () => {
    const m = dk();
    const ks = await buildKillswitchCredential(m.signer, { target: ROBOT, reason: 'x' });
    expect(verifyKillswitchCredential(ks, null).ok).toBe(false);
    expect(verifyKillswitchCredential(ks, {}).ok).toBe(false);
    expect(verifyKillswitchCredential(ks, null, { trustedAuthorities: new Set() }).ok).toBe(false);
    expect(verifyKillswitchCredential(ks, null, { trustedAuthorities: new Set([m.did]) }).ok).toBe(true);

    const dc = await buildDecommission(m.signer, { robotDid: ROBOT, reason: 'x' });
    expect(verifyDecommission(dc, null, { robotDid: ROBOT }).ok).toBe(false);

    const g = await buildAccessGrant(m.signer, { robotDid: ROBOT, resource: 'door', operations: ['open'], validSeconds: 60 });
    expect(verifyAccessGrant(g, null).ok).toBe(false);
    expect(verifyAccessGrant(g, null, { trustedOperators: new Set([m.did]) }).ok).toBe(true);

    const lease = await buildDelegationLease(m.signer, { robotDid: ROBOT, leaseId: 'L', scope: { maxForceN: 5000 }, validSeconds: 60 });
    expect(verifyDelegationLease(lease, null, { expectedRobot: ROBOT }).ok).toBe(false);

    const sc = await buildPhysicalScopeCredential(m.signer, { subjectDid: ROBOT, maxForceN: 5000 } as any);
    expect(verifyPhysicalScopeCredential(sc, null, { subjectDid: ROBOT }).ok).toBe(false);

    const report = checkConformance([], 'ul-3300');
    const att = await buildConformanceAttestation(m.signer, { robotDid: ROBOT, report });
    expect(verifyConformanceAttestation(att, null).ok).toBe(false);

    const odd = await buildOddCredential(m.signer, { robotDid: ROBOT, domain: { maxSpeedMps: 50 } });
    expect(verifyOddCredential(odd, null, { robotDid: ROBOT }).ok).toBe(false);
    expect(verifyOddCredential(odd, null, { trustedOperators: new Set([m.did]) }).ok).toBe(true);

    const mem = await buildSwarmMembership(m.signer, { swarmId: 's', robotDid: ROBOT });
    expect(verifySwarmMembership(mem, null, { swarmId: 's' }).ok).toBe(false);
    expect(verifySwarmMembership(mem, null, { coordinatorDid: m.did }).ok).toBe(true);
  });

  it('refuses DTN authority credentials signed by a did:key with no keys', async () => {
    const m = dk();
    const tok = await dtn.buildFreshnessToken(m.signer, { subjectDid: ROBOT, epoch: 5, nonce: 'n' });
    expect(dtn.verifyFreshnessToken(tok, null, { expectedSubject: ROBOT, replay: { verifierEpoch: 5, expectedNonce: 'n' } })).toBeUndefined();
    const sch = await dtn.buildAutonomySchedule(m.signer, {
      subjectDid: ROBOT,
      steps: [{ maxStalenessEpochs: 10, physicalScope: { maxForceN: 10000 } }],
    });
    expect(dtn.verifyAutonomySchedule(sch, null, { expectedSubject: ROBOT })).toBeUndefined();
    const root = await dtn.buildValidityRoot(m.signer, { validIds: ['urn:forged'], epoch: 5 });
    const w = dtn.buildValidityWitness({ validIds: ['urn:forged'], credentialId: 'urn:forged' });
    expect(dtn.verifyValidityWitness(w, root, null, { credentialId: 'urn:forged', verifierEpoch: 5 }).ok).toBe(false);
    const rv = await dtn.buildConditionalRevocation(m.signer, { targetCredentialId: 'urn:c', subjectDid: ROBOT, deadlineEpoch: 1 });
    expect(dtn.verifyConditionalRevocation(rv, null)).toBeUndefined();
  });

  it('accepts a pinned self-attestation and refuses a pin for someone else', async () => {
    const m = dk();
    const ks = await buildKillswitchCredential(m.signer, { target: ROBOT, reason: 'x' });
    const opts = { window: 'from_required' as const };
    expect(verifyRoboticsCredential(ks, null, 'KillSwitchCredential', opts).ok).toBe(false);
    expect(verifyRoboticsCredential(ks, pinned(m.did), 'KillSwitchCredential', opts).ok).toBe(true);
    expect(verifyRoboticsCredential(ks, null, 'KillSwitchCredential', { ...opts, issuerDid: m.did }).ok).toBe(true);
    expect(verifyRoboticsCredential(ks, pinned(ROBOT), 'KillSwitchCredential', opts).ok).toBe(false);
    // L9: a string is never a trusted set.
    expect(verifyRoboticsCredential(ks, null, 'KillSwitchCredential', { ...opts, trustedIssuers: m.did as any }).ok).toBe(false);
  });

  it('collects nothing for a threshold with no key map or member set', async () => {
    const parties = [dk(), dk(), dk()];
    const obs = await Promise.all(
      parties.map((p, i) =>
        dtn.buildRangeObservation(p.signer, {
          targetDid: ROBOT,
          observerPosition: [i * 10, 0, 0],
          measuredRangeM: Math.abs(100 - i * 10),
          nonce: 'n',
          epoch: 1,
        })
      )
    );
    const none = collectVerified(obs, null, dtn.RANGE_OBSERVATION_TYPE, undefined, 'if_present', 'observer');
    expect(none).toEqual([]);
    expect(dtn.locationConfirmed(obs, null, [100, 0, 0], 1, 3)).toBe(false);
    const members = parties.map((p) => p.did);
    expect(dtn.locationConfirmed(obs, null, [100, 0, 0], 1, 3, { trustedIssuers: members })).toBe(true);
  });

  it('lets an approver set stand in for keys in a physical quorum', async () => {
    const ps = [dk(), dk(), dk()];
    const aps = await Promise.all(ps.map((p) => buildActionApproval(p.signer, { actionId: 'cut', robotDid: ROBOT, validSeconds: 60 })));
    expect(verifyActionAuthorization(aps, { actionId: 'cut', robotDid: ROBOT, approverKeys: {}, threshold: 2 })[0]).toBe(false);
    const [ok, who] = verifyActionAuthorization(aps, {
      actionId: 'cut',
      robotDid: ROBOT,
      approverKeys: {},
      threshold: 2,
      approverSet: new Set(ps.map((p) => p.did)),
    });
    expect(ok).toBe(true);
    expect(who.length).toBe(3);
  });

  it('pins an access request to the robot the verified grant names', async () => {
    const op = dk();
    const robot = dk();
    const grant = await buildAccessGrant(op.signer, { robotDid: robot.did, resource: 'door', operations: ['open'], validSeconds: 600 });
    const req = await buildAccessRequest(robot.signer, { robotDid: robot.did, resource: 'door', operation: 'open' });
    expect(authorizeAccess(grant, req, null, null, { seenNonces: new Set() }).ok).toBe(false);
    const ops = { trustedOperators: new Set([op.did]) };
    expect(authorizeAccess(grant, req, null, null, { seenNonces: new Set(), ...ops }).ok).toBe(true);
  });
});

describe('L2: caller-built credentials prove nothing', () => {
  it('ignores unsigned, hand-built credentials in every predicate', () => {
    const members = ['did:web:m0', 'did:web:m1', 'did:web:m2'];
    const forged = members.map((m) => ({
      type: ['VerifiableCredential', dtn.DISTRESS_TYPE],
      issuer: m,
      credentialSubject: { id: 'did:web:bad', observer: m, epoch: 5 },
    }));
    expect(dtn.isQuarantined(forged, null, 'did:web:bad', 3, new Set(members), [0, 10], { trustedIssuers: members })).toBe(false);
    const claims = members.map((m) => ({
      type: ['VerifiableCredential', dtn.PERCEPTION_CLAIM_TYPE],
      issuer: m,
      credentialSubject: { id: m, sceneNonce: 's', feature: 'f', value: 1 },
    }));
    expect(dtn.crossCheckPerception(claims, null, 1, 1, { trustedIssuers: members })).toEqual({ corroborated: [], flagged: [] });
  });
});

describe('M1: chains need their origin', () => {
  it('refuses an ownership chain with no origin owner', async () => {
    const m = dk();
    const t = await buildOwnershipTransfer(m.signer, { robotDid: ROBOT, toOwner: m.did });
    expect(verifyOwnershipChain([t], null, { robotDid: ROBOT }).ok).toBe(false);
    expect(verifyOwnershipChain([t], null, { robotDid: ROBOT, originOwner: 'did:web:owner' }).ok).toBe(false);
    // The links alone verify for a did:key owner with no key source, but name no current owner.
    const r = verifyOwnershipChain([t], null, { robotDid: ROBOT, originOwner: m.did, historyOnly: true });
    expect(r.ok).toBe(true);
    expect(r.currentOwner).toBeUndefined();
    expect(r.lastOwner).toBe(m.did);
    // Without the robot's head the current owner is unconfirmed.
    expect(verifyOwnershipChain([t], null, { robotDid: ROBOT, originOwner: m.did }).ok).toBe(false);
  });

  it('confirms the current owner with the head of a did:key robot, needing no key source', async () => {
    const owner = dk();
    const robot = dk();
    const t = await buildOwnershipTransfer(owner.signer, { robotDid: robot.did, toOwner: owner.did });
    const head = await buildOwnershipHead(robot.signer, {
      robotDid: robot.did,
      owner: owner.did,
      headTransferId: t.id as string,
    });
    const r = verifyOwnershipChain([t], null, { robotDid: robot.did, originOwner: owner.did, custodyHead: head });
    expect(r.ok).toBe(true);
    expect(r.currentOwner).toBe(owner.did);
  });

  it('refuses custody and control chains with no origin', async () => {
    const jane = dk();
    const a = dk();
    const good = await buildHandoff(a.signer, {
      taskId: 't',
      fromActor: jane.did,
      toActor: a.did,
      release: await buildRelease(jane.signer, { taskId: 't', toActor: a.did }),
    });
    expect(verifyHandoffChain([good], null, { taskId: 't', requireRelease: true }).ok).toBe(false);
    expect(verifyHandoffChain([good], null, { taskId: 't', requireRelease: true, originActor: jane.did }).ok).toBe(true);
    const c = dk();
    const h = await buildControlHandoff(c.signer, { robotDid: ROBOT, fromController: jane.did, mode: 'teleoperated' });
    const keys = { [c.did]: c.pub };
    expect(verifyControlChain([h], keys, { robotDid: ROBOT }).ok).toBe(false);
    expect(verifyControlChain([h], keys, { robotDid: ROBOT, originController: jane.did }).ok).toBe(true);
  });
});

describe('M2: preservesOrNarrows', () => {
  it('keeps issuer, status, validFrom and top-level fields', () => {
    const o: Obj = {
      type: ['VerifiableCredential', 'X'],
      id: 'urn:old',
      issuer: 'did:x:authority',
      validFrom: '2026-06-01T00:00:00Z',
      credentialStatus: { type: 'BitstringStatusListEntry', statusListIndex: '1' },
      credentialSubject: { id: 'did:x:r', role: 'low' },
    };
    const same = { ...o, id: 'urn:new' };
    const without = (k: string) => Object.fromEntries(Object.entries(same).filter(([key]) => key !== k));
    expect(dtn.preservesOrNarrows(o, same)).toBe(true);
    expect(dtn.preservesOrNarrows(o, { ...same, validFrom: '2000-01-01T00:00:00Z' })).toBe(false);
    expect(dtn.preservesOrNarrows(o, without('validFrom'))).toBe(false);
    expect(dtn.preservesOrNarrows(o, { ...same, issuer: 'did:x:someone-else' })).toBe(false);
    expect(dtn.preservesOrNarrows(o, { ...same, issuer: 'did:x:auth2' }, 'did:x:auth2')).toBe(true);
    expect(dtn.preservesOrNarrows(o, without('credentialStatus'))).toBe(false);
    expect(dtn.preservesOrNarrows(o, { ...same, credentialStatus: null })).toBe(false);
    expect(dtn.preservesOrNarrows(o, { ...same, evidence: ['x'] })).toBe(false);
  });
});

describe('L1: leasePermits reads signed data', () => {
  it('refuses a re-dated copy of the lease', async () => {
    const op = dk();
    const lease = await buildDelegationLease(op.signer, { robotDid: ROBOT, leaseId: 'L', scope: { maxForceN: 50 }, validSeconds: 60 });
    const sub = lease.credentialSubject as Obj;
    const keys = { [op.did]: op.pub };
    const later = new Date(Date.now() + 30 * 86400_000);
    const fake = { ...lease, validUntil: '2099-01-01T00:00:00Z' };
    expect(leasePermits(sub, { forceN: 10 }, fake, { keys, now: later })).toBe(false);
    expect(leasePermits(sub, { forceN: 10 }, lease, { keys })).toBe(true);
  });
});

describe('L3: teleop never throws on malformed shapes', () => {
  it('refuses a list mode and survives a list subject', async () => {
    const c = dk();
    const h = await buildControlHandoff(c.signer, { robotDid: ROBOT, fromController: 'did:x:b', mode: 'teleoperated' });
    (h.credentialSubject as Obj).mode = ['teleoperated'];
    const listMode = await resign(h, c.signer);
    expect(verifyControlChain([listMode], { [c.did]: c.pub }, { robotDid: ROBOT, originController: 'did:x:b' }).ok).toBe(false);
    const odd = { validFrom: '2026-01-01T00:00:00Z', credentialSubject: ['x'] } as Obj;
    expect(controllerAt([odd], '2026-06-01T00:00:00Z')).toBeNull();
    expect(checkControlContinuity([odd]).ok).toBe(false);
  });
});

describe('L4: unknown ODD dimensions', () => {
  it('puts an unknown dimension out of domain', () => {
    const r = checkInDomain({ maxPayloadKg: 1 }, { maxPayloadKg: 500 });
    expect(r.ok).toBe(false);
    // Its only member is unknown, so it also sets no limit the check can read.
    expect(r.reasons).toEqual(['unknown_dimension: maxPayloadKg', 'domain_malformed: the domain sets no limit']);
    expect(checkInDomain({ maxSpeedMps: 2 }, { maxSpeedMps: 1 }).ok).toBe(true);
  });
});

describe('L5: perception claims need a scene and a feature', () => {
  it('leaves out claims with a null sceneNonce', async () => {
    const ps = [dk(), dk(), dk()];
    const creds: Obj[] = [];
    for (const p of ps) {
      const c = await dtn.buildPerceptionClaim(p.signer, { sceneNonce: 's', feature: 'f', value: 1, epoch: 1 });
      (c.credentialSubject as Obj).sceneNonce = null;
      creds.push(await resign(c, p.signer));
    }
    const members = ps.map((p) => p.did);
    const pairs = collectVerified(creds, null, dtn.PERCEPTION_CLAIM_TYPE, undefined, 'if_present', null, members);
    expect(pairs.length).toBe(3);
    expect(dtn.crossCheckPerception(creds, null, 1, 1, { trustedIssuers: members })).toEqual({ corroborated: [], flagged: [] });
    expect(() => dtn.crossCheckPerception(creds, null, 1, 1, { sceneNonce: '', trustedIssuers: members })).toThrow();
  });
});

describe('L6: integers stay within 2^53 - 1', () => {
  it('refuses 2^53', () => {
    expect(strictInt(2 ** 53 - 1)).toBe(2 ** 53 - 1);
    expect(strictInt(2 ** 53)).toBeNull();
    expect(dtn.epochAcceptable(2 ** 53, { verifierEpoch: 2 ** 53 - 1, tier: 'routine' })).toBe(false);
  });
});

describe('L7: ACCEPT needs issuedAt and a bounded session', () => {
  it('refuses an ACCEPT with no issuedAt or an endless session', async () => {
    const a = dk();
    const b = dk();
    const policy = new TrustPolicy({ acceptUnknown: true } as any);
    const hello = await buildHello(a.signer, { proposedScope: ['move'] });
    const acc = await buildAccept(b.signer, { hello, helloKeys: null, policy, offeredScope: ['move'] });
    expect(verifyAccept(acc, null, { hello, policy }).ok).toBe(true);
    const { issuedAt: _i, ...noIssued } = acc;
    expect(verifyAccept(await resign(noIssued, b.signer), null, { hello, policy }).ok).toBe(false);
    const endless = await resign({ ...acc, validUntil: '2099-01-01T00:00:00Z' }, b.signer);
    expect(verifyAccept(endless, null, { hello, policy }).ok).toBe(false);
  });
});

describe('L10: a rejection dated slightly ahead still vetoes', () => {
  it('counts a not-yet-valid rejection as a veto, never an early approval', async () => {
    const a1 = dk();
    const a2 = dk();
    const keys = { [a1.did]: a1.pub, [a2.did]: a2.pub };
    const aps = await Promise.all([a1, a2].map((a) => buildActionApproval(a.signer, { actionId: 'cut', robotDid: ROBOT })));
    const ahead = new Date(Date.now() + 5000);
    const rej = await buildActionApproval(a2.signer, { actionId: 'cut', robotDid: ROBOT, decision: 'reject', validFrom: ahead });
    const opts = { actionId: 'cut', robotDid: ROBOT, approverKeys: keys, threshold: 2 };
    expect(verifyActionAuthorization(aps, opts)[0]).toBe(true);
    expect(verifyActionAuthorization([...aps, rej], opts)[0]).toBe(false);
    const early = await buildActionApproval(a1.signer, { actionId: 'cut', robotDid: ROBOT, validFrom: ahead });
    expect(verifyActionAuthorization([early, aps[1]], opts)[0]).toBe(false);
  });
});

describe('L11: integrity chain continues from the prior head', () => {
  it('refuses a fresh zero-risk chain once the verifier remembers the head', async () => {
    const node = dk();
    const a1 = await dtn.buildIntegrityRiskAttestation(node.signer, { cumulativeRisk: 0.6, epoch: 1 });
    const a2 = await dtn.buildIntegrityRiskAttestation(node.signer, {
      cumulativeRisk: 0.7,
      epoch: 2,
      prevHash: dtn.integrityAttestationHash(a1),
    });
    const fresh = await dtn.buildIntegrityRiskAttestation(node.signer, { cumulativeRisk: 0, epoch: 3 });
    const pin = { verifierEpoch: 3, expectedSubject: node.did };
    const head = dtn.integrityAttestationHash(a2);
    expect(dtn.verifyIntegrityChain([a1, a2], null, pin)).toBeDefined();
    expect(dtn.verifyIntegrityChain([fresh], null, pin)).toBeDefined();
    expect(dtn.verifyIntegrityChain([fresh], null, { ...pin, priorHead: head, seenEpoch: 2 })).toBeUndefined();
    const a3 = await dtn.buildIntegrityRiskAttestation(node.signer, { cumulativeRisk: 0.8, epoch: 3, prevHash: head });
    expect(dtn.verifyIntegrityChain([a2, a3], null, { ...pin, priorHead: head, seenEpoch: 2 })).toBeDefined();
    expect(dtn.verifyIntegrityChain([a1, a2], null, { ...pin, seenEpoch: 2 })).toBeUndefined();
  });
});

describe('W5 L5: a conformance report about one robot', () => {
  it('counts only that robot and refuses an attestation about another', async () => {
    const other = {
      type: ['VerifiableCredential', 'RobotSafetyRecordCredential'],
      credentialSubject: { id: 'did:x:other', totalEvents: 1, logHead: 'u' },
    };
    const mine = checkConformance([other], 'ul-3300', { robotDid: ROBOT });
    const anyone = checkConformance([other], 'ul-3300');
    expect(mine.robotDid).toBe(ROBOT);
    expect(mine.satisfiedCount).toBeLessThan(anyone.satisfiedCount);
    const s = dk();
    const att = await buildConformanceAttestation(s.signer, { robotDid: 'did:x:other', report: mine });
    expect(verifyConformanceAttestation(att, { [s.did]: s.pub }).ok).toBe(false);
  });
});

describe('geoscoped grants end in time', () => {
  const region = { type: 'sphere', centerM: [0, 0, 0], radiusM: 50 };

  it('refuses to build a grant with no validSeconds', async () => {
    const m = dk();
    for (const bad of [undefined, 0, -5, 1.5, Number.NaN]) {
      await expect(
        dtn.buildGeoscopedGrant(m.signer, { holderDid: ROBOT, grantId: 'g', region, validSeconds: bad as any })
      ).rejects.toThrow();
    }
  });

  it('builds a grant with an expiry and refuses it afterwards', async () => {
    const m = dk();
    const from = new Date('2026-01-01T00:00:00Z');
    const g = await dtn.buildGeoscopedGrant(m.signer, {
      holderDid: ROBOT,
      grantId: 'g',
      region,
      validSeconds: 3600,
      validFrom: from,
    });
    expect(g.validUntil).toBe('2026-01-01T01:00:00Z');
    const keys = { [m.did]: m.pub };
    expect(dtn.verifyGeoscopedGrant(g, keys, undefined, new Date('2026-01-01T00:30:00Z'))).toBeDefined();
    expect(dtn.verifyGeoscopedGrant(g, keys, undefined, new Date('2026-01-01T02:00:00Z'))).toBeUndefined();
  });

  it('checks a sub-grant against everything its parent limits', async () => {
    const m = dk();
    const keys = { [m.did]: m.pub };
    const inner = { type: 'sphere', centerM: [0, 0, 0], radiusM: 10 };
    const grant = (grantId: string, r: Obj, physicalScope?: Obj) =>
      dtn.buildGeoscopedGrant(m.signer, {
        holderDid: ROBOT,
        grantId,
        region: r,
        physicalScope,
        parentGrantId: grantId === 'p' ? undefined : 'p',
        // A sub-grant ends before its parent, also when the clock ticks between the two.
        validSeconds: grantId === 'p' ? 3600 : 1800,
      });
    const parent = await grant('p', region, { maxForceN: 10 });
    expect(dtn.verifyGeoscopedGrant(parent, keys)).toBeDefined();
    expect(dtn.verifyGeoscopedSubGrant(await grant('a', inner, { maxForceN: 5 }), parent, { rootKeys: keys })).toBeDefined();
    expect(dtn.verifyGeoscopedSubGrant(await grant('b', inner, { maxForceN: 1000 }), parent, { rootKeys: keys })).toBeUndefined();
    expect(dtn.verifyGeoscopedSubGrant(await grant('c', inner), parent, { rootKeys: keys })).toBeUndefined();
    expect(dtn.verifyGeoscopedSubGrant(await grant('d', { ...region, radiusM: 500 }, { maxForceN: 5 }), parent, { rootKeys: keys })).toBeUndefined();
    expect(dtn.verifyGeoscopedSubGrant(await grant('e', inner, { maxForceN: 5 }), null as any, { rootKeys: keys })).toBeUndefined();
  });

  it('refuses a grant that carries no validUntil', async () => {
    const m = dk();
    const g = await dtn.buildGeoscopedGrant(m.signer, { holderDid: ROBOT, grantId: 'g', region, validSeconds: 3600 });
    const { validUntil: _u, proof: _p, ...rest } = g as Obj;
    const open = await resign(rest, m.signer);
    expect(dtn.verifyGeoscopedGrant(open, { [m.did]: m.pub })).toBeUndefined();
  });
});
