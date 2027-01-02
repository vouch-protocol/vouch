/**
 * The shared heartbeat equivocation vector (TypeScript side): every case's
 * verdict and reason, plus adversarial proofs. Python, Rust and Go read the
 * same vector.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import { describe, expect, it } from 'vitest';

import {
  isCanaryValue,
  isDidSyntax,
  predecessorKey,
  predecessorProblem,
  MAX_PROOFS_CHECKED,
  proofAppliesTo,
  verifyEquivocationProof,
} from '../src/lineage';
import { newEd25519KeyPair } from '../src/ed25519-key';

const vector = JSON.parse(
  fs.readFileSync(path.join(__dirname, '../../../test-vectors/heartbeat-equivocation/vector.json'), 'utf8')
);
const did: string = vector.agent_did;
const b64: string = vector.ed25519.public_key_b64;

describe('equivocation vector', () => {
  it('has the nine shared cases', () => expect(vector.cases).toHaveLength(9));
  for (const c of vector.cases) {
    it(c.name, () => {
      for (const key of [did, b64, new Uint8Array(Buffer.from(b64, 'base64'))]) {
        // The vector's heartbeats have one signature.
        expect(verifyEquivocationProof(c.proof, key, { requirePostQuantum: false })).toEqual({
          valid: c.expected_valid,
          reason: c.expected_reason,
        });
      }
    });
  }
});

describe('proofAppliesTo vector', () => {
  it('has the cap and the four cases', () => {
    expect(vector.max_proofs_checked).toBe(MAX_PROOFS_CHECKED);
    expect(vector.applies_cases).toHaveLength(4);
  });
  for (const c of vector.applies_cases) {
    it(c.name, () => {
      const found = proofAppliesTo(c.proofs, did, did);
      const index = found === null ? null : c.proofs.indexOf(found);
      expect(index).toBe(c.expected_index);
    });
  }
});

describe('adversarial proofs', () => {
  const fresh = () => structuredClone(vector.cases[0].proof);
  const reason = (p: unknown, k: crypto.KeyObject | Uint8Array | string = did) =>
    verifyEquivocationProof(p, k, { requirePostQuantum: false }).reason;
  it('refuses other keys and tampering', () => {
    expect(reason(fresh())).toBe('equivocation_proven');
    const other = newEd25519KeyPair().publicKey;
    expect(reason(fresh(), other)).toBe('proof_signature_invalid');
    expect(reason(fresh(), new Uint8Array([1, 2, 3]))).toBe('proof_key_unusable');
    expect(reason(fresh(), 'not a key')).toBe('proof_key_unusable');
    const muts: Array<[(p: any) => void, string]> = [
      [(p) => (p.heartbeats[1].session_id = 'urn:uuid:tampered'), 'proof_signature_invalid'],
      [(p) => (p.heartbeats[1].predecessor = 'genesis'), 'proof_signature_invalid'],
      [(p) => (p.heartbeats[0].proof.proofPurpose = 'authentication'), 'proof_signature_invalid'],
      [(p) => delete p.heartbeats[0].proof, 'proof_signature_invalid'],
      [
        (p) => {
          p.heartbeats[0].lineage = [{ x: 1 }];
          p.heartbeats[1].authorityState = { y: 2 };
        },
        'equivocation_proven',
      ],
      [(p) => (p.type = 'Other'), 'proof_malformed:type'],
      [(p) => (p.agent = ''), 'proof_malformed:agent'],
      [(p) => (p.heartbeats = [p.heartbeats[0]]), 'proof_malformed:two heartbeats are needed'],
      [(p) => (p.heartbeats[0] = 'x'), 'proof_malformed:heartbeat'],
      [(p) => (p.agent = 'did:key:z6MkOther'), 'proof_subject_mismatch'],
    ];
    for (const [field, bad] of [
      ['version', '2.0'],
      ['interval_index', -1],
      ['interval_index', 1.5],
      ['canaryCommitment', 'uAAA'],
      ['issued_at', '2026-12-03 06:00:00'],
      ['predecessor', null],
      ['predecessor', { session: '' }],
      ['subject_did', 'not a did'],
      ['audience', []],
      ['authorityStateDigest', 'uEiA'],
      ['behavioralDigest', []],
    ] as Array<[string, unknown]>) {
      muts.push([(p) => (p.heartbeats[0][field] = bad), 'proof_malformed:heartbeat']);
    }
    for (const [f, want] of muts) {
      const p = fresh();
      f(p);
      expect(reason(p)).toBe(want);
    }
    expect(reason([])).toBe('proof_malformed:type');
  });
  it('proofAppliesTo finds the proof for its agent only', () => {
    const proofs = [vector.cases[2].proof, vector.cases[0].proof];
    expect(proofAppliesTo(proofs, did, did)).toBe(proofs[1]);
    expect(proofAppliesTo(proofs, 'did:web:x', did)).toBeNull();
    expect(proofAppliesTo(proofs.slice(0, 1), did, did)).toBeNull();
  });
});

describe('heartbeat shape helpers', () => {
  it('follow the reference', () => {
    for (const ok of ['did:key:z6Mk', 'did:web:example.com', 'did:web:example.com%3A8443:a:b', 'did:a1:x', 'did:web::x']) {
      expect(isDidSyntax(ok)).toBe(true);
    }
    for (const bad of ['did:Web:x', 'did:web:', 'did:web:x:', 'did::x', 'did:web', 'dad:web:x', 'did:web:a%2', 'did:web:a%zz', 'did:web:a b', 'did:web:é']) {
      expect(isDidSyntax(bad)).toBe(false);
    }
    const a43 = 'A'.repeat(43);
    expect(isCanaryValue('u' + a43)).toBe(true);
    expect(isCanaryValue('u' + 'A'.repeat(42) + 'B')).toBe(false);
    expect(isCanaryValue('u' + 'A'.repeat(42))).toBe(false);
    expect(isCanaryValue(5)).toBe(false);
    expect(predecessorProblem('genesis')).toBeNull();
    expect(predecessorProblem({ session: 's' })).toBeNull();
    expect(predecessorProblem({ session: '' })).not.toBeNull();
    expect(predecessorProblem({ session: 's', x: 1 })).not.toBeNull();
    expect(predecessorProblem(null)).not.toBeNull();
    expect(predecessorKey({ session: 's' })).toBe('session:s');
  });
});
