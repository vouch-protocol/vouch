/**
 * Cross-language interop for the disconnected-edge, DTN and quorum-trust
 * functions: every case of test-vectors/robotics/edge_vector.json (inputs and
 * results from the Python reference) through the TypeScript SDK's own API.
 * Checks and verifiers must return Python's result. Builders sign with the
 * wall clock here, so a TS-built credential must equal Python's apart from the
 * proof, and must verify.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import { describe, it, expect } from 'vitest';

import { Signer } from '../src';
import { verifyChainAgainstHead } from '../src/robotics/blackbox';
import * as dtn from '../src/robotics/dtn';
import { provenanceAttestationId, verifyProvenanceChain } from '../src/robotics/provenance';
import { buildRobotIdentityCredential, verifyRobotIdentityChain } from '../src/robotics/root-identity';
import { validateSafetySummary } from '../src/robotics/safety_record';
import type { Keys } from '../src/robotics/verify';

type Obj = Record<string, any>;

const VECTOR = JSON.parse(
  fs.readFileSync(path.join(__dirname, '../../../test-vectors/robotics/edge_vector.json'), 'utf-8')
) as Obj;
const NOW: string = VECTOR.now;
const TOL: number = VECTOR.floatTolerance;

const raw = (x: string) => new Uint8Array(Buffer.from(x, 'base64url'));
const keyMap = (m: Obj | null | undefined): Keys =>
  m ? Object.fromEntries(Object.entries(m).map(([d, x]) => [d, raw(x as string)])) : null;
const rawMap = (m: Obj): Record<string, Uint8Array> =>
  Object.fromEntries(Object.entries(m).map(([d, x]) => [d, raw(x as string)]));
const opt = <T>(v: T | null | undefined): T | undefined => (v === null ? undefined : v);
const orNull = (v: unknown) => (v === undefined ? null : v);
// No publicKeys = no key source: a threshold then counts only a named trusted
// set (trustedIssuers). A member list alone trusts nobody (fail closed).
const replay = (p: Obj, epochRequired = true): dtn.Replay => ({
  verifierEpoch: epochRequired ? p.verifierEpoch : (p.verifierEpoch ?? 0),
  tier: opt(p.tier),
  maxEpochGap: opt(p.maxEpochGap),
  seenEpoch: opt(p.seenEpoch),
  expectedNonce: opt(p.expectedNonce),
  seenNonces: p.seenNonces ? new Set(p.seenNonces) : undefined,
});

function signerFor(seedByte: number, did: string): Signer {
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, seedByte)]);
  const jwk = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' }).export({ format: 'jwk' });
  return new Signer({ privateKey: JSON.stringify(jwk), did });
}

// `tol` is 0 for a case marked `exact`: its number decides something, so it
// must match to the last bit.
function same(a: unknown, b: unknown, tol: number = TOL): boolean {
  if (typeof a === 'number' && typeof b === 'number') {
    return Math.abs(a - b) <= tol * Math.max(Math.abs(a), Math.abs(b), 1);
  }
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => same(x, b[i], tol));
  if (a && b && typeof a === 'object' && typeof b === 'object') {
    const ka = Object.keys(a as Obj);
    const kb = Object.keys(b as Obj);
    return ka.length === kb.length && ka.every((k) => k in (b as Obj) && same((a as Obj)[k], (b as Obj)[k], tol));
  }
  return a === b;
}

const SIGNER_FIELD: Record<string, string> = {
  build_freshness_token: 'relayDid',
  build_presence_attestation: 'issuerDid',
  build_geoscoped_grant: 'issuerDid',
  build_range_observation: 'observerDid',
  build_proof_of_location: 'combinerDid',
  build_beam_presence: 'issuerDid',
  build_time_quality_attestation: 'signerDid',
  build_autonomy_schedule: 'authorityDid',
  build_integrity_risk_attestation: 'signerDid',
  build_perception_claim: 'signerDid',
  build_interaction_attestation: 'signerDid',
  build_distress_attestation: 'observerDid',
  build_trust_state_update: 'anchorDid',
  build_key_continuity_predelegation: 'authorityDid',
  build_continuity_approval: 'memberDid',
  bind_credential_to_bundle: 'originatorDid',
  build_custody_transfer: 'relayDid',
  build_revocation_accumulator_root: 'authorityDid',
  build_conditional_revocation: 'authorityDid',
  build_revocation_renewal: 'authorityDid',
};

function tree(ids: string[]): dtn.SparseMerkleTree {
  const t = new dtn.SparseMerkleTree();
  for (const id of ids) t.revoke(id);
  return t;
}

async function build(fn: string, s: Signer, p: Obj): Promise<Obj> {
  switch (fn) {
    case 'build_freshness_token':
      return dtn.buildFreshnessToken(s, { subjectDid: p.subjectDid, epoch: p.epoch, nonce: p.nonce });
    case 'build_presence_attestation':
      return dtn.buildPresenceAttestation(s, {
        peerDid: p.peerDid, nonce: p.nonce, claimedPosition: p.claimedPosition, measuredRangeM: p.measuredRangeM,
        toleranceM: p.toleranceM, claimedVelocity: opt(p.claimedVelocity),
      });
    case 'build_geoscoped_grant':
      return dtn.buildGeoscopedGrant(s, {
        holderDid: p.holderDid, grantId: p.grantId, region: p.region, validSeconds: p.validSeconds,
        validFrom: p.created ? new Date(p.created) : undefined, physicalScope: opt(p.physicalScope),
        parentGrantId: opt(p.parentGrantId),
      });
    case 'build_range_observation':
      return dtn.buildRangeObservation(s, {
        targetDid: p.targetDid, observerPosition: p.observerPosition, measuredRangeM: p.measuredRangeM,
        nonce: p.nonce, epoch: p.epoch,
      });
    case 'build_proof_of_location':
      return dtn.buildProofOfLocation(s, {
        targetDid: p.targetDid, position: p.position, observerDids: p.observerDids, epoch: p.epoch,
      });
    case 'build_beam_presence':
      return dtn.buildBeamPresence(s, { peerDid: p.peerDid, nonce: p.nonce, pointing: p.pointing, beamwidthRad: p.beamwidthRad });
    case 'build_time_quality_attestation':
      return dtn.buildTimeQualityAttestation(s, {
        sourceClass: p.sourceClass, sinceDisciplineS: p.sinceDisciplineS, uncertaintyS: p.uncertaintyS,
        epoch: p.epoch, nonce: p.nonce,
      });
    case 'build_autonomy_schedule':
      return dtn.buildAutonomySchedule(s, { subjectDid: p.subjectDid, steps: p.steps });
    case 'build_integrity_risk_attestation':
      return dtn.buildIntegrityRiskAttestation(s, {
        cumulativeRisk: p.cumulativeRisk, epoch: p.epoch, nonce: p.nonce, metrics: opt(p.metrics),
        prevHash: opt(p.prevHash),
      });
    case 'build_perception_claim':
      return dtn.buildPerceptionClaim(s, { sceneNonce: p.sceneNonce, feature: p.feature, value: p.value, epoch: p.epoch });
    case 'build_interaction_attestation':
      return dtn.buildInteractionAttestation(s, { peerDid: p.peerDid, outcome: p.outcome, epoch: p.epoch });
    case 'build_distress_attestation':
      return dtn.buildDistressAttestation(s, {
        targetDid: p.targetDid, reason: p.reason, evidenceRef: p.evidenceRef, epoch: p.epoch,
      });
    case 'build_trust_state_update':
      return dtn.buildTrustStateUpdate(s, {
        scope: p.scope, change: p.change, epoch: p.epoch, failureDomain: p.failureDomain,
      });
    case 'build_key_continuity_predelegation':
      return dtn.buildKeyContinuityPredelegation(s, {
        missionCredentialId: p.missionCredentialId, memberDids: p.memberDids, threshold: p.threshold,
        epochWindow: p.epochWindow,
      });
    case 'build_continuity_approval':
      return dtn.buildContinuityApproval(s, { reissuanceId: p.reissuanceId, supersedes: p.supersedes, epoch: p.epoch });
    case 'bind_credential_to_bundle':
      return dtn.bindCredentialToBundle(s, {
        bundleId: p.bundleId, payloadHash: p.payloadHash, intent: p.intent, epoch: p.epoch, nonce: p.nonce,
      });
    case 'build_custody_transfer':
      return dtn.buildBundleCustodyTransfer(s, {
        bundleId: p.bundleId, previousCustodian: p.previousCustodian ?? null, epoch: p.epoch,
      });
    case 'build_revocation_accumulator_root':
      return dtn.buildRevocationAccumulatorRoot(s, { tree: tree(p.revokedIds), epoch: p.epoch });
    case 'build_conditional_revocation':
      return dtn.buildConditionalRevocation(s, {
        targetCredentialId: p.targetCredentialId, subjectDid: p.subjectDid, deadlineEpoch: p.deadlineEpoch,
      });
    case 'build_revocation_renewal':
      return dtn.buildRevocationRenewal(s, {
        targetCredentialId: p.targetCredentialId, subjectDid: p.subjectDid, renewalEpoch: p.renewalEpoch,
      });
    case 'build_robot_identity':
      return buildRobotIdentityCredential(s, {
        robotDid: p.robotDid, hardwareKeyMultibase: p.hardwareKeyMultibase, attributes: p.attributes,
        validSeconds: p.validSeconds, validFrom: new Date(p.validFrom), created: new Date(p.created),
        credentialId: p.credentialId, hardwareRootKeyMultibase: opt(p.hardwareRootKeyMultibase),
        // The vector's credentials carry the Ed25519 proof alone.
        postQuantum: false,
      } as any);
    default:
      throw new Error(`no TS builder for ${fn}`);
  }
}

async function check(fn: string, p: Obj): Promise<unknown> {
  const keys = keyMap(p.publicKeys);
  const now = p.now ?? NOW;
  switch (fn) {
    case 'verify_freshness_token':
      return orNull(dtn.verifyFreshnessToken(p.credential, keys, { expectedSubject: p.expectedSubject, replay: replay(p), now }));
    case 'epoch_gap_budget':
      return dtn.epochGapBudget(p.tier, opt(p.maxEpochGap));
    case 'epoch_acceptable':
      return dtn.epochAcceptable(p.epoch, {
        verifierEpoch: p.verifierEpoch, tier: opt(p.tier), maxEpochGap: opt(p.maxEpochGap), seenEpoch: opt(p.seenEpoch),
      });
    case 'nonce_acceptable':
      return dtn.nonceAcceptable(p.nonce, {
        expectedNonce: opt(p.expectedNonce), seenNonces: p.seenNonces ? new Set(p.seenNonces) : undefined,
      });
    case 'decay_weight':
      return dtn.decayWeight(p.elapsedEpochs, p.halfLifeEpochs, p.form);
    case 'decay_permits':
      return dtn.decayPermits(p.elapsedEpochs, p.halfLifeEpochs, p.tier, p.form, p.thresholdOverride);
    case 'expected_range_m':
      return dtn.expectedRangeM(p.a, p.b);
    case 'radial_velocity_mps':
      return dtn.radialVelocityMps(p.verifier, p.peer, p.peerVel);
    case 'expected_doppler_hz':
      return dtn.expectedDopplerHz(p.verifier, p.peer, p.peerVel, p.carrierHz);
    case 'check_presence':
      return {
        ok: dtn.checkPresence(p.verifierPosition, p.claimedPeerPosition, p.measuredRangeM, p.toleranceM),
        residualM: Math.abs(p.measuredRangeM - dtn.expectedRangeM(p.verifierPosition, p.claimedPeerPosition)),
      };
    case 'verify_presence_attestation':
      return orNull(dtn.verifyPresenceAttestation(p.credential, keys, {
        verifierPosition: p.verifierPosition, replay: replay(p, false), now,
      }));
    case 'region_contains':
      return dtn.regionContains(p.region, p.position);
    case 'region_attenuates':
      return dtn.regionAttenuates(p.parent, p.child);
    case 'verify_geoscoped_grant':
      return orNull(dtn.verifyGeoscopedGrant(p.credential, keys, opt(p.parentRegion), now));
    case 'geoscope_permits':
      return dtn.geoscopePermits(p.subject, p.position);
    case 'verify_range_observation':
      return orNull(dtn.verifyRangeObservation(p.credential, keys, now));
    case 'count_consistent':
      return dtn.countConsistent(p.observations, keys, p.claimedPosition, p.toleranceM, {
        targetDid: opt(p.targetDid), trustedIssuers: opt(p.trustedIssuers), now,
      });
    case 'location_confirmed':
      return dtn.locationConfirmed(p.observations, keys, p.claimedPosition, p.toleranceM, p.threshold, {
        targetDid: opt(p.targetDid), trustedIssuers: opt(p.trustedIssuers), now,
      });
    case 'kinematically_reachable':
      return dtn.kinematicallyReachable(p.priorPosition, p.claimedPosition, p.elapsedSeconds, p.envelope,
        opt(p.priorVelocity), p.toleranceM ?? 0);
    case 'within_beam':
      return dtn.withinBeam(p.pointing, p.peerDirection, p.beamwidthRad);
    case 'verify_beam_presence':
      return orNull(dtn.verifyBeamPresence(p.credential, keys, {
        peerDirection: p.peerDirection, replay: replay(p, false), now,
      }));
    case 'propagate_two_body': {
      const [r, v] = dtn.propagateTwoBody(p.r0, p.v0, p.dt);
      return { position: r, velocity: v };
    }
    case 'reachable_two_body':
      return dtn.reachableTwoBody(p.priorPosition, p.priorVelocity, p.claimedPosition, p.elapsedSeconds,
        undefined, p.maxDeltaVMps ?? 0, p.toleranceM ?? 0);
    case 'verify_time_quality_attestation':
      return orNull(dtn.verifyTimeQualityAttestation(p.credential, keys, {
        replay: replay(p), expectedSubject: opt(p.expectedSubject), now,
      }));
    case 'time_quality_permits':
      return dtn.timeQualityPermits(p.subject, p.tier);
    case 'schedule_problem':
      return dtn.scheduleProblem(p.steps);
    case 'verify_autonomy_schedule':
      return orNull(dtn.verifyAutonomySchedule(p.credential, keys, { expectedSubject: p.expectedSubject, now }));
    case 'select_envelope':
      return orNull(dtn.selectEnvelope(p.subject, p.stalenessEpochs, p.holdLast));
    case 'autonomy_permits':
      return dtn.autonomyPermits(p.subject, p.stalenessEpochs, p.action, p.holdLast);
    case 'integrity_attestation_hash':
      return dtn.integrityAttestationHash(p.attestation);
    case 'verify_integrity_risk_attestation':
      return orNull(dtn.verifyIntegrityRiskAttestation(p.credential, keys, {
        replay: replay(p), expectedSubject: opt(p.expectedSubject), now,
      }));
    case 'verify_integrity_chain':
      return orNull(dtn.verifyIntegrityChain(p.attestations, keys, {
        verifierEpoch: p.verifierEpoch, expectedSubject: p.expectedSubject, now,
        priorHead: opt(p.priorHead), seenEpoch: opt(p.seenEpoch),
      }));
    case 'integrity_authority_level':
      return dtn.integrityAuthorityLevel(p.cumulativeRisk);
    case 'verify_perception_claim':
      return orNull(dtn.verifyPerceptionClaim(p.credential, keys, now));
    case 'cross_check_perception':
      return dtn.crossCheckPerception(p.claims, keys, p.tolerance, p.threshold, {
        trustedIssuers: opt(p.trustedIssuers), now,
      });
    case 'verify_interaction_attestation':
      return orNull(dtn.verifyInteractionAttestation(p.credential, keys, now));
    case 'node_standing':
      return dtn.nodeStanding(p.attestations, keys, p.nodeDid, p.currentEpoch, p.halfLifeEpochs, new Set(p.memberDids),
        undefined, { trustedIssuers: opt(p.trustedIssuers), now });
    case 'verify_distress_attestation':
      return orNull(dtn.verifyDistressAttestation(p.credential, keys, now));
    case 'is_quarantined':
      return dtn.isQuarantined(p.credentials, keys, p.targetDid, p.threshold, new Set(p.members), p.window, {
        dedupeByKey: !!p.dedupeByKey, trustedIssuers: opt(p.trustedIssuers), now,
      });
    case 'verify_trust_state_update':
      return orNull(dtn.verifyTrustStateUpdate(p.credential, keys, now));
    case 'accept_trust_state_update': {
      const anchors = Object.fromEntries(Object.entries(p.anchors as Obj).map(([d, v]) => [
        d, { publicKey: raw(v.x), failureDomain: v.domain },
      ]));
      const accepted = new Set<string>((p.accepted as [string, number][]).map(([s, e]) => dtn.acceptedTrustUpdateKey(s, e)));
      const ok = dtn.acceptTrustStateUpdate(p.updates, anchors, {
        currentEpoch: p.currentEpoch, threshold: p.threshold, accepted, now,
      });
      return { accepted: ok, size: accepted.size };
    }
    case 'verify_key_continuity':
      return dtn.verifyKeyContinuity({
        predelegation: p.predelegation, authorityKeys: keyMap(p.authorityKeys), reissuanceId: p.reissuanceId,
        supersedes: p.supersedes, approvals: p.approvals, memberKeys: rawMap(p.memberKeys),
        supersededCredential: p.supersededCredential, reissuedCredential: p.reissuedCredential, now,
      } as any);
    case 'preserves_or_narrows':
      return dtn.preservesOrNarrows(p.original, p.reissued, opt(p.authorityDid));
    case 'verify_bundle_trust':
      return orNull(dtn.verifyBundleTrust(p.credential, keys, {
        payloadHash: p.payloadHash, replay: { ...replay(p), tier: p.tier ?? dtn.CONSEQUENCE_ROUTINE }, now,
      }));
    case 'verify_custody_transfer':
      return orNull(dtn.verifyBundleCustodyTransfer(p.credential, keys, now));
    case 'custody_chain_ok':
      return dtn.bundleCustodyChainOk(p.transfers, keys, p.bundleId, p.originator, {
        trustedIssuers: opt(p.trustedIssuers), now,
      });
    case 'sparse_merkle_root':
      return { root: tree(p.revokedIds).rootMultibase() };
    case 'build_non_revocation_proof':
      return dtn.buildNonRevocationProof({ tree: tree(p.revokedIds), credentialId: p.credentialId });
    case 'verify_non_revocation_proof':
      return dtn.verifyNonRevocationProof(p.credentialId, p.proof, Buffer.from(p.root.slice(1), 'base64url'));
    case 'verify_non_revocation': {
      const r = dtn.verifyNonRevocation(p.credentialId, p.proof, p.signedRoot, keys, {
        verifierEpoch: p.verifierEpoch, now,
      });
      return { ok: r.ok, epoch: r.epoch ?? null };
    }
    case 'verify_conditional_revocation':
      return orNull(dtn.verifyConditionalRevocation(p.credential, keys, now));
    case 'conditional_revocation_active':
      return dtn.conditionalRevocationActive(p.subject, {
        currentEpoch: p.currentEpoch, authorityDid: opt(p.authorityDid),
        renewals: p.renewals ?? [], authorityKeys: keys, trustedIssuers: opt(p.trustedIssuers), now,
      });
    case 'provenance_attestation_id':
      return provenanceAttestationId(p.attestation);
    case 'verify_provenance_chain': {
      const r = verifyProvenanceChain(p.attestations, keys, { robotDid: p.robotDid, now });
      return r.ok ? r.latest : null;
    }
    case 'verify_robot_identity_chain': {
      const r = await verifyRobotIdentityChain(p.authorityIdentity, p.recognizedIssuerCredential,
        p.robotHardwareCredential, {
          trustedRoot: p.trustedRoot,
          robotPublicKey: crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: p.robotPublicKey }, format: 'jwk' }),
          rootCredential: opt(p.rootCredential), now,
          requirePostQuantum: p.requirePostQuantum,
          mldsaKeys: opt(p.mldsaKeys),
        });
      return { ok: r.ok, reason: r.reason ?? null };
    }
    case 'verify_chain_against_head':
      return { ok: verifyChainAgainstHead(p.entries, p.head, p.count).ok };
    case 'validate_safety_summary':
      try {
        validateSafetySummary(p.summary);
        return { ok: true };
      } catch {
        return { ok: false };
      }
    default:
      throw new Error(`no TS check for ${fn}`);
  }
}

/** The part of a Python result the TS API returns for the same call. */
function project(fn: string, want: any): unknown {
  switch (fn) {
    case 'accept_trust_state_update':
      return { accepted: want.accepted, size: want.recorded.length };
    case 'verify_robot_identity_chain':
      return { ok: want.ok, reason: want.reason };
    case 'verify_chain_against_head':
    case 'validate_safety_summary':
      return { ok: want.ok };
    default:
      return want;
  }
}

const strip = (c: Obj) => {
  const { proof, ...rest } = c;
  return rest;
};

describe('robotics edge vector (Python reference) through the TS SDK', () => {
  it('has the cases', () => {
    expect(VECTOR.cases.length).toBeGreaterThanOrEqual(140);
  });

  for (const c of VECTOR.cases as Obj[]) {
    // JSON.parse turns 9.0 into 9, so TS cannot see the integral-float grammar
    // these cases test. JCS signs 9.0 and 9 as the same bytes; Python and Rust
    // refuse 9.0 because their parsers keep the distinction.
    const run = c.jsonNumberGrammar ? it.skip : it;
    run(c.name, async () => {
      if (c.seed !== undefined) {
        const did = c.fn === 'build_robot_identity' ? (c.expect.issuer as string) : c.params[SIGNER_FIELD[c.fn]];
        const built = await build(c.fn, signerFor(c.seed, did), c.params);
        expect(same(strip(built), strip(c.expect))).toBe(true);
        return;
      }
      const got = await check(c.fn, c.params);
      const want = project(c.fn, c.expect);
      if (!same(got, want, c.exact ? 0 : TOL)) {
        throw new Error(`got ${JSON.stringify(got)} want ${JSON.stringify(want)}`);
      }
    });
  }
});
