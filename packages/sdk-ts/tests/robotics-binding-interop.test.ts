/**
 * Cross-language interop for robotics issuer binding.
 *
 * Runs every case of test-vectors/robotics/binding_vector.json (Python-signed,
 * with the verdict the Python reference computed) through the TypeScript SDK
 * and requires the same verdict: proofs bound to the issuer DID, strict
 * windows, and threshold predicates that count verified issuers. The Rust core
 * and the Go SDK run the same vector.
 */

import * as fs from 'fs';
import * as path from 'path';

import { describe, it, expect } from 'vitest';

import { verifyAccessGrant } from '../src/robotics/access';
import { openEntry, verifyBlackboxHead, verifyKillswitchCredential } from '../src/robotics/blackbox';
import { verifyPhysicalScopeCredential } from '../src/robotics/capability';
import { verifyConformanceAttestation } from '../src/robotics/conformance';
import { verifyDelegationLease } from '../src/robotics/lease';
import { verifyHandoffChain } from '../src/robotics/custody';
import * as dtn from '../src/robotics/dtn';
import { verifyCustodyChain, verifyDecommission, verifyKeyRotation } from '../src/robotics/lifecycle';
import { verifyActionAuthorization } from '../src/robotics/physical_quorum';
import { type Keys, type Window, collectVerified, verifyRoboticsCredential } from '../src/robotics/verify';

type Obj = Record<string, any>;

const VECTOR = JSON.parse(
  fs.readFileSync(path.join(__dirname, '../../../test-vectors/robotics/binding_vector.json'), 'utf-8')
) as Obj;

const raw = (x: string): Uint8Array => new Uint8Array(Buffer.from(x, 'base64url'));
const keyMap = (m: Obj): Record<string, Uint8Array> =>
  Object.fromEntries(Object.entries(m).map(([d, x]) => [d, raw(x as string)]));

function run(c: Obj): Obj {
  const now: string = c.now ?? '2026-01-01T00:02:00Z';
  // trustedIssuers is the member set a threshold counts when there is no key source.
  const trusted: string[] | null = c.trustedIssuers ?? null;
  const pairs = (list: Obj[], keys: Record<string, Uint8Array>, type: string, role: string | null) =>
    collectVerified(list, keys, type, now, 'if_present', role, trusted);
  switch (c.kind) {
    case 'credential': {
      let keys: Keys = null;
      if (c.keysMode === 'map') keys = keyMap(c.keys);
      else if (c.keysMode === 'bare') keys = raw(c.keys);
      const r = verifyRoboticsCredential(c.credential, keys, c.expectedType ?? null, {
        window: c.window as Window,
        now,
        issuerDid: c.issuerDid ?? null,
        trustedIssuers: trusted,
      });
      return r.ok ? { ok: true, issuer: r.issuer } : { ok: false, issuer: null };
    }
    case 'quarantine': {
      const keys = keyMap(c.keys);
      const p = pairs(c.credentials, keys, dtn.DISTRESS_TYPE, 'observer');
      return {
        quarantined: dtn.isQuarantined(
          p,
          c.targetDid,
          c.threshold,
          new Set(c.members),
          [c.window[0], c.window[1]],
          c.dedupeByKey ? keys : undefined
        ),
      };
    }
    case 'trust_update': {
      const anchors = Object.fromEntries(
        Object.entries(c.anchors as Obj).map(([d, a]) => [d, { publicKey: raw(a.x), failureDomain: a.domain }])
      );
      return {
        accepted: dtn.acceptTrustStateUpdate(c.updates, anchors, {
          currentEpoch: c.currentEpoch,
          threshold: c.threshold,
          now,
        }),
      };
    }
    case 'key_continuity':
      return {
        confirmed: dtn.verifyKeyContinuity({
          predelegation: c.predelegation,
          authorityKeys: keyMap(c.authorityKeys),
          reissuanceId: c.reissuanceId,
          supersedes: c.supersedes,
          approvals: c.approvals,
          memberKeys: keyMap(c.memberKeys),
          supersededCredential: c.supersededCredential,
          reissuedCredential: c.reissuedCredential,
          now,
        }),
      };
    case 'perception_cross_check': {
      const p = pairs(c.claims, keyMap(c.keys), dtn.PERCEPTION_CLAIM_TYPE, 'id');
      return dtn.crossCheckPerception(p, c.tolerance, c.threshold);
    }
    case 'location': {
      const p = pairs(c.observations, keyMap(c.keys), dtn.RANGE_OBSERVATION_TYPE, 'observer');
      const target = c.targetDid ?? undefined;
      return {
        confirmed: dtn.locationConfirmed(p, c.claimedPosition, c.toleranceM, c.threshold, target),
        count: dtn.countConsistent(p, c.claimedPosition, c.toleranceM, target),
      };
    }
    case 'bundle_custody': {
      const p = pairs(c.transfers, keyMap(c.keys), dtn.CUSTODY_TRANSFER_TYPE, null);
      return { ok: dtn.custodyChainOk(p, c.bundleId, c.originator) };
    }
    case 'physical_quorum': {
      const [authorized, approvers] = verifyActionAuthorization(c.approvals, {
        actionId: c.actionId,
        robotDid: c.robotDid,
        approverKeys: keyMap(c.keys),
        threshold: c.threshold,
        approverSet: c.approverSet ?? undefined,
        now,
      });
      return { authorized, approvers };
    }
    case 'handoff_chain': {
      const r = verifyHandoffChain(c.handoffs, keyMap(c.keys), {
        taskId: c.taskId,
        originActor: c.originActor ?? undefined,
        requireRelease: c.requireRelease,
        now,
      });
      return { ok: r.ok, currentHolder: r.ok ? r.currentHolder ?? null : null };
    }
    case 'ownership_chain': {
      const r = verifyCustodyChain(c.transfers, keyMap(c.keys), {
        robotDid: c.robotDid,
        originOwner: c.originOwner ?? undefined,
        now,
      });
      return { ok: r.ok, currentOwner: r.ok ? r.currentOwner ?? null : null };
    }
    case 'key_rotation':
      return { ok: verifyKeyRotation(c.credential, raw(c.trustedKey), { robotDid: c.robotDid ?? undefined, now }).ok };
    case 'blackbox_head':
      return { ok: verifyBlackboxHead(c.head, keyMap(c.keys), c.entries, { now }).ok };
    case 'authority': {
      // Authority credentials signed by a freshly minted did:key, with no key source.
      const t = trusted ? new Set(trusted) : undefined;
      const cred = c.credential;
      switch (c.fn) {
        case 'killswitch':
          return { ok: verifyKillswitchCredential(cred, null, { trustedAuthorities: t, now }).ok };
        case 'decommission':
          return { ok: verifyDecommission(cred, null, { trustedAuthorities: t, robotDid: c.robotDid, now }).ok };
        case 'access_grant':
          return { ok: verifyAccessGrant(cred, null, { trustedOperators: t, now }).ok };
        case 'lease':
          return { ok: verifyDelegationLease(cred, null, { expectedRobot: c.robotDid, trustedIssuers: t, now }).ok };
        case 'physical_scope':
          return { ok: verifyPhysicalScopeCredential(cred, null, { subjectDid: c.robotDid, now }).ok };
        case 'conformance_attestation':
          return { ok: verifyConformanceAttestation(cred, null, { robotDid: c.robotDid, trustedIssuers: t, now }).ok };
      }
      throw new Error(`unknown authority fn ${c.fn}`);
    }
    case 'blackbox_open':
      try {
        return { opens: true, payload: openEntry(c.entry, raw(c.aesKeyB64Url)) };
      } catch {
        return { opens: false };
      }
  }
  throw new Error(`unknown case kind ${c.kind}`);
}

describe('robotics issuer binding (cross-language interop)', () => {
  it('reaches the Python verdict on every binding case', () => {
    const cases = VECTOR.cases as Obj[];
    expect(cases.length).toBeGreaterThanOrEqual(60);
    for (const c of cases) {
      const got = run(c);
      for (const [k, want] of Object.entries(c.expect as Obj)) {
        expect(got[k], `${c.name}: field ${k}`).toEqual(want);
      }
    }
  });
});
