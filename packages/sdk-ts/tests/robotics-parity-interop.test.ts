/**
 * Cross-language interop for the robotics parity functions: every case of
 * test-vectors/robotics/parity_vector.json (Python-signed, with the Python
 * reference's verdicts) through the TypeScript SDK, plus builder round trips.
 */

import * as fs from 'fs';
import * as path from 'path';

import { describe, it, expect } from 'vitest';

import { Signer, generateIdentity } from '../src';
import * as dom from '../src/robotics/domain';
import * as dtn from '../src/robotics/dtn';
import { verifyPassport } from '../src/robotics/passport';
import { verifyRobotCredential } from '../src/robotics/pq';
import { checkCredentialStatus } from '../src/robotics/revocation';
import type { Keys } from '../src/robotics/verify';
import { useRealPostQuantumDefaults } from './pq-defaults-helper';

type Obj = Record<string, any>;

// This harness runs with the package's real post-quantum defaults. The vector
// carries Ed25519-signed credentials, so every check here opts out itself.
useRealPostQuantumDefaults();
const OPT_OUT = { requirePostQuantum: false } as const;

const VECTOR = JSON.parse(
  fs.readFileSync(path.join(__dirname, '../../../test-vectors/robotics/parity_vector.json'), 'utf-8')
) as Obj;

const keyMap = (m: Obj | null): Keys =>
  m ? Object.fromEntries(Object.entries(m).map(([d, x]) => [d, new Uint8Array(Buffer.from(x as string, 'base64url'))])) : null;

function run(c: Obj): Obj {
  const now: string = c.now ?? '2026-01-01T00:02:00Z';
  const keys = keyMap(c.keys ?? null);
  switch (c.kind) {
    case 'odd_credential': {
      const r = dom.verifyOddCredential(c.credential, keys, {
        robotDid: c.robotDid ?? undefined,
        trustedOperators: c.trustedOperators ? new Set(c.trustedOperators) : undefined,
        now,
        ...OPT_OUT,
      });
      return { ok: r.ok, domain: r.ok ? r.domain : null };
    }
    case 'check_in_domain': {
      const r = dom.checkInDomain(c.domain, c.observed);
      return { ok: r.ok, codes: r.reasons.map((x) => x.split(':')[0]) };
    }
    case 'odd_conformance': {
      const r = dom.verifyOddConformance(c.credential, keys, { domain: c.domain, now, ...OPT_OUT });
      return { ok: r.ok, inDomain: r.ok ? r.subject!.inDomain : null };
    }
    case 'human_handover':
      return { ok: dom.verifyHumanHandover(c.credential, keys, { scope: c.scope, now, ...OPT_OUT }).ok };
    case 'handover_ack':
      return { ok: dom.verifyHandoverAck(c.credential, keys, { handover: c.handover, now, ...OPT_OUT }).ok };
    case 'validity_witness': {
      const r = dtn.verifyValidityWitness(c.witness, c.signedRoot, keys, {
        credentialId: c.credentialId,
        verifierEpoch: c.verifierEpoch,
        tier: c.tier,
        maxEpochGap: c.maxEpochGap ?? undefined,
        seenEpoch: c.seenEpoch ?? undefined,
        now: '2026-01-01T00:02:00Z',
        ...OPT_OUT,
      });
      return { ok: r.ok, epoch: r.ok ? r.epoch : null };
    }
    case 'snapshot_freshness': {
      const v = dtn.evaluateSnapshotFreshness({
        tier: c.tier,
        credentialStatus: c.credentialStatus,
        snapshot: c.snapshot,
        credentialIssuer: c.credentialIssuer,
        keys,
        now,
        ...OPT_OUT,
      });
      return { allow: v.allow, tier: v.tier, stalenessSeconds: v.stalenessSeconds ?? null };
    }
    case 'status_check':
      try {
        return {
          result: checkCredentialStatus(c.credential, c.statusList, c.keys ? { keys, now, ...OPT_OUT } : {}),
          error: false,
        };
      } catch {
        return { result: null, error: true };
      }
    case 'pq_mldsa_map':
      return {
        ok: verifyRobotCredential(c.credential, keyMap(c.edKeys), { mldsaPublicKey: c.mldsaKeys, now, ...OPT_OUT }),
      };
    case 'passport_issuer': {
      const r = verifyPassport(c.credential, keys, { now, ...OPT_OUT });
      return { ok: r.ok, issuer: r.ok ? r.summary!.issuer : null };
    }
    case 'swarm_membership':
      return {
        ok: dom.verifySwarmMembership(c.credential, keys, {
          swarmId: c.swarmId ?? undefined,
          coordinatorDid: c.coordinatorDid ?? undefined,
          now,
          ...OPT_OUT,
        }).ok,
      };
    case 'collective_action':
      return dom.verifyCollectiveAction(c.credential, keys, { memberships: c.memberships, now, ...OPT_OUT });
    case 'control_chain': {
      const r = dom.verifyControlChain(c.handoffs, keys, {
        robotDid: c.robotDid,
        originController: c.originController ?? undefined,
        now,
        ...OPT_OUT,
      });
      return {
        ok: r.ok,
        currentController: r.ok ? r.currentController : null,
        controllerAt: dom.controllerAt(c.handoffs, '2026-01-01T00:00:10Z'),
        continuous: dom.checkControlContinuity(c.handoffs).ok,
      };
    }
  }
  throw new Error(`unknown case kind ${c.kind}`);
}

describe('robotics parity (cross-language interop)', () => {
  it('reaches the Python verdict on every parity case', () => {
    const cases = VECTOR.cases as Obj[];
    expect(cases.length).toBeGreaterThanOrEqual(60);
    for (const c of cases) {
      const got = run(c);
      for (const [k, want] of Object.entries(c.expect as Obj)) {
        expect(got[k], `${c.name}: ${k}`).toEqual(want);
      }
    }
  });

  it('builds what the Python reference builds and verifies it', async () => {
    const make = async (did: string) => {
      const k = await generateIdentity('example.com');
      return new Signer({ privateKey: k.privateKeyJwk, did });
    };
    const auth = await make('did:web:authority.example.com');
    const ids = Array.from({ length: 9 }, (_, i) => `urn:cred:${i}`);
    const root = await dtn.buildValidityRoot(auth, { validIds: ids, epoch: 40, postQuantum: false });
    const py = (VECTOR.cases as Obj[]).find((c) => c.kind === 'validity_witness')!;
    expect((root.credentialSubject as Obj).validSetRoot).toBe(py.signedRoot.credentialSubject.validSetRoot);
    const w = dtn.buildValidityWitness({ validIds: ids, credentialId: 'urn:cred:3' });
    expect(w).toEqual(py.witness);
    const robot = await make('did:web:robot.example.com');
    const person = await make('did:web:person.example.com');
    const domain = { maxSpeedMps: 1, allowedZones: ['a'] };
    const att = await dom.buildOddConformance(robot, { domain, observed: { maxSpeedMps: 2, zones: ['a'] }, intervalIndex: 1, postQuantum: false });
    expect((att.credentialSubject as Obj).inDomain).toBe(false);
    const scope = { maxForceN: 20, maxSpeedNearHumansMps: 0.25 };
    const ho = await dom.buildHumanHandover(robot, { recipient: person.getDid(), objectId: 'cup', forceN: 5, speedMps: 0.5, scope, postQuantum: false });
    expect((ho.credentialSubject as Obj).inEnvelope).toBe(false);
    const ack = await dom.buildHandoverAck(person, { handover: ho, postQuantum: false });
    expect((ack.credentialSubject as Obj).handoverRef).toBe((ho.proof as Obj).proofValue);
  });
});
