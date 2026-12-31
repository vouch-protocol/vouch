/**
 * Cross-language interop for the disconnected-edge (DTN) robotics primitives.
 *
 * Loads the shared vector at test-vectors/robotics/dtn_vector.json (Python-signed,
 * PAD-106 to PAD-124) and proves the TypeScript SDK verifies every credential and
 * reproduces the sparse-Merkle revocation root byte-for-byte — the same vector the
 * Rust core interop test uses.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import { describe, it, expect } from 'vitest';

import * as dtn from '../src/robotics/dtn';
import { useRealPostQuantumDefaults } from './pq-defaults-helper';

type Obj = Record<string, unknown>;

// This harness runs with the package's real post-quantum defaults. The vector
// carries Ed25519-signed credentials, so every check here opts out itself.
useRealPostQuantumDefaults();
const OPT_OUT = { requirePostQuantum: false } as const;
type Vec3 = [number, number, number];

const VECTOR = JSON.parse(
  fs.readFileSync(path.join(__dirname, '../../../test-vectors/robotics/dtn_vector.json'), 'utf-8')
) as Obj;

function pubKey(): crypto.KeyObject {
  const x = VECTOR.issuerPublicKeyRawB64Url as string;
  return crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x } as crypto.JsonWebKey, format: 'jwk' });
}

const v3 = (v: unknown): Vec3 => v as Vec3;

const NOW = '2026-07-19T12:00:00Z';

describe('disconnected-edge interop', () => {
  it('verifies every Python-signed DTN credential', () => {
    const pk = pubKey();
    const keys = { [VECTOR.issuerDid as string]: pk };
    const creds = VECTOR.credentials as Obj[];
    // A bare key never verifies a did:web issuer.
    expect(dtn.verifyConditionalRevocation(creds[3].credential as Obj, pk, NOW, OPT_OUT)).toBeUndefined();
    for (const entry of creds) {
      const cred = entry.credential as Obj;
      const sub = cred.credentialSubject as Obj;
      const v = entry.verify as Obj;
      const kind = v.kind as string;
      let ok = false;
      switch (kind) {
        case 'freshness_token':
          ok = !!dtn.verifyFreshnessToken(cred, keys, {
            expectedSubject: sub.id as string,
            replay: { verifierEpoch: v.verifierEpoch as number, tier: v.tier as string, expectedNonce: 'fx' },
            now: NOW,
            ...OPT_OUT,
          });
          break;
        case 'presence':
          ok = !!dtn.verifyPresenceAttestation(cred, keys, {
            verifierPosition: v3(v.verifierPosition),
            replay: { verifierEpoch: 0, expectedNonce: v.expectedNonce as string },
            now: NOW,
            ...OPT_OUT,
          });
          break;
        case 'geoscope': {
          const g = dtn.verifyGeoscopedGrant(cred, keys, undefined, NOW, OPT_OUT);
          ok = !!g && dtn.geoscopePermits(g, v3(v.position));
          break;
        }
        case 'conditional_revocation':
          ok = !!dtn.verifyConditionalRevocation(cred, keys, NOW, OPT_OUT);
          break;
        case 'range_observation':
          ok = !!dtn.verifyRangeObservation(cred, keys, NOW, OPT_OUT);
          break;
        case 'beam_presence':
          ok = !!dtn.verifyBeamPresence(cred, keys, {
            peerDirection: v3(v.peerDirection),
            replay: { verifierEpoch: 0, expectedNonce: v.expectedNonce as string },
            now: NOW,
            ...OPT_OUT,
          });
          break;
        case 'distress':
          ok = !!dtn.verifyDistressAttestation(cred, keys, NOW, OPT_OUT);
          break;
        case 'trust_state_update':
          ok = !!dtn.verifyTrustStateUpdate(cred, keys, NOW, OPT_OUT);
          break;
        case 'time_quality': {
          const t = dtn.verifyTimeQualityAttestation(cred, keys, {
            replay: { verifierEpoch: sub.epoch as number, expectedNonce: sub.nonce as string },
            now: NOW,
            ...OPT_OUT,
          });
          ok = !!t && dtn.timeQualityPermits(t, v.tier as string);
          break;
        }
        case 'integrity_risk':
          ok = !!dtn.verifyIntegrityRiskAttestation(cred, keys, {
            replay: { verifierEpoch: sub.epoch as number, expectedNonce: sub.nonce as string },
            now: NOW,
            ...OPT_OUT,
          });
          break;
        case 'perception_claim':
          ok = !!dtn.verifyPerceptionClaim(cred, keys, NOW, OPT_OUT);
          break;
        case 'bundle':
          ok = !!dtn.verifyBundleTrust(cred, keys, {
            payloadHash: v.payloadHash as string,
            replay: { verifierEpoch: sub.epoch as number, tier: dtn.CONSEQUENCE_ROUTINE, expectedNonce: sub.nonce as string },
            now: NOW,
            ...OPT_OUT,
          });
          break;
        default:
          throw new Error(`unknown verify kind: ${kind}`);
      }
      expect(ok, `verify ${entry.name as string}`).toBe(true);
    }
  });

  it('reproduces the sparse-Merkle root and verifies proofs', () => {
    const pk = pubKey();
    const keys = { [VECTOR.issuerDid as string]: pk };
    const acc = VECTOR.accumulator as Obj;
    const tree = new dtn.SparseMerkleTree();
    for (const cid of acc.revokedIds as string[]) tree.revoke(cid);
    expect(tree.rootMultibase()).toBe(acc.rootMultibase as string);

    const signed = acc.signedRoot as Obj;
    const epoch = (signed.credentialSubject as Obj).epoch as number;
    const opts = { verifierEpoch: 42, tier: dtn.CONSEQUENCE_CRITICAL, now: NOW, ...OPT_OUT };
    expect(dtn.verifyNonRevocation(acc.nonRevokedId as string, acc.nonRevokedProof as Obj, signed, keys, opts)).toEqual({
      ok: true,
      epoch,
    });
    expect(dtn.verifyNonRevocation(acc.revokedId as string, acc.revokedProof as Obj, signed, keys, opts).ok).toBe(false);
    // A root older than one already accepted is a rollback.
    expect(
      dtn.verifyNonRevocation(acc.nonRevokedId as string, acc.nonRevokedProof as Obj, signed, keys, { ...opts, seenEpoch: epoch + 1 }).ok
    ).toBe(false);
  });
});
