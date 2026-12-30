/**
 * Robot post-quantum signing tests (TypeScript). Mirrors the Python
 * vouch/robotics/pq.py module: hybrid Ed25519 + ML-DSA-44 signing, dual verify
 * auto-detected from the proof cryptosuite, and the software re-sign migration.
 *
 * The cross-language interop cases verify the Python-signed hybrid robot
 * identity credential pinned in the shared interop vector: the TypeScript
 * verifier accepts what the Python module produced.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import {
  Signer,
  generateIdentity,
  signRobotPostQuantum,
  isPostQuantum,
  verifyRobotPostQuantum,
  verifyRobotCredential,
  migrateToPostQuantum,
  PQ_CRYPTOSUITE,
  DATA_INTEGRITY_CRYPTOSUITE,
  decodeMultikey,
} from '../src';
import { kd } from './robotics-test-keys';
import { withRealDefaults } from './pq-defaults-helper';
import { generateMLDSAKeyPair } from '../src/data-integrity-hybrid';

const VECTOR = JSON.parse(
  fs.readFileSync(
    path.join(__dirname, '../../../test-vectors/robotics/vector.json'),
    'utf8'
  )
);

const ROBOT = 'did:web:robot.example.com';

function publicKeyFromJwk(jwk: unknown): crypto.KeyObject {
  return crypto.createPublicKey({ key: jwk as crypto.JsonWebKey, format: 'jwk' });
}

/**
 * A fresh Signer plus its Ed25519 public key (JWK) and ML-DSA-44 public
 * multikey, for local round-trip signing and verification.
 */
async function newRobotSigner() {
  const keys = await generateIdentity('robot.example.com');
  const signer = new Signer({ mldsaKey: generateMLDSAKeyPair(), privateKey: keys.privateKeyJwk, did: ROBOT });
  const edJwk = JSON.parse(keys.publicKeyJwk);
  const mldsaMultikey = signer.publicKeyMLDSAMultikey();
  return { signer, edJwk, edPub: publicKeyFromJwk(edJwk), mldsaMultikey };
}

/** A minimal robot identity credential body (no proof). */
function robotCredentialBody(): Record<string, unknown> {
  return {
    '@context': [
      'https://www.w3.org/ns/credentials/v2',
      'https://vouch-protocol.com/contexts/v1',
    ],
    type: ['VerifiableCredential', 'RobotIdentityCredential'],
    issuer: ROBOT,
    validFrom: '2026-01-01T00:00:00Z',
    credentialSubject: {
      id: ROBOT,
      make: 'Acme Robotics',
      model: 'AR-7',
      serial: 'SN-000123',
    },
  };
}

describe('post-quantum robot credential (cross-language interop)', () => {
  it('verifies the Python-generated hybrid robot identity credential', () => {
    const ok = verifyRobotCredential(VECTOR.pq_robot_identity_credential, kd(VECTOR.pq_robot_identity_credential, VECTOR.robot_public_key_jwk), { mldsaPublicKey: VECTOR.robot_mldsa_public_multikey });
    expect(ok).toBe(true);
  });

  it('detects the hybrid credential as post-quantum', () => {
    expect(isPostQuantum(VECTOR.pq_robot_identity_credential)).toBe(true);
  });

  it('verifies the pinned hybrid credential directly with verifyPq', () => {
    const ok = verifyRobotPostQuantum(
      VECTOR.pq_robot_identity_credential,
      VECTOR.robot_public_key_jwk,
      VECTOR.robot_mldsa_public_multikey
    );
    expect(ok).toBe(true);
  });
});

describe('post-quantum signing round-trip', () => {
  it('signs a robot credential as a proof set and verifies it', async () => {
    const { signer, edJwk, mldsaMultikey } = await newRobotSigner();
    const signed = await signRobotPostQuantum(robotCredentialBody(), signer);

    const proofs = signed.proof as Array<Record<string, unknown>>;
    expect(Array.isArray(proofs)).toBe(true);
    expect(proofs.map((p) => p.cryptosuite)).toEqual([
      DATA_INTEGRITY_CRYPTOSUITE,
      PQ_CRYPTOSUITE,
    ]);
    // The pre-alignment composite is never emitted.
    expect(proofs.some((p) => p.cryptosuite === 'hybrid-eddsa-mldsa44-jcs-2026')).toBe(false);
    // Rust convention: {issuer}#key-1 for Ed25519, {issuer}#key-2 for ML-DSA.
    expect(proofs[0].verificationMethod).toBe(`${ROBOT}#key-1`);
    expect(proofs[1].verificationMethod).toBe(`${ROBOT}#key-2`);
    expect((proofs[1].proofValue as string).startsWith('u')).toBe(true);
    expect(isPostQuantum(signed)).toBe(true);

    const ok = verifyRobotCredential(signed, kd(signed, edJwk), {
      mldsaPublicKey: mldsaMultikey,
    });
    expect(ok).toBe(true);
  });

  it('strips any existing proof before signing hybrid', async () => {
    const { signer, edJwk, mldsaMultikey } = await newRobotSigner();
    // Sign classical first, then re-sign hybrid over the same body.
    const classical = await signer.attachProof(robotCredentialBody());
    const signed = await signRobotPostQuantum(classical, signer);
    expect(isPostQuantum(signed)).toBe(true);
    const ok = verifyRobotCredential(signed, kd(signed, edJwk), {
      mldsaPublicKey: mldsaMultikey,
    });
    expect(ok).toBe(true);
  });
});

describe('raw ML-DSA-44 keys of every first byte', () => {
  // About one ML-DSA-44 key in 256 begins with the byte '{', which a key map
  // also begins with. The key must still verify its credentials.
  it('verifies a credential signed under a key whose first byte is a brace', async () => {
    let found: Awaited<ReturnType<typeof newRobotSigner>> | undefined;
    for (let i = 0; i < 5000 && !found; i++) {
      const candidate = await newRobotSigner();
      if (decodeMultikey(candidate.mldsaMultikey).rawKey[0] === 0x7b) found = candidate;
    }
    expect(found).toBeDefined();
    const { signer, edJwk, mldsaMultikey } = found!;
    const signed = await signRobotPostQuantum(robotCredentialBody(), signer);
    expect(
      verifyRobotCredential(signed, kd(signed, edJwk), { mldsaPublicKey: mldsaMultikey })
    ).toBe(true);
    const raw = decodeMultikey(mldsaMultikey).rawKey;
    expect(verifyRobotCredential(signed, kd(signed, edJwk), { mldsaPublicKey: raw })).toBe(true);
    (signed.credentialSubject as Record<string, unknown>).serial = 'SN-999999';
    expect(
      verifyRobotCredential(signed, kd(signed, edJwk), { mldsaPublicKey: mldsaMultikey })
    ).toBe(false);
  }, 120000);
});

describe('hybrid verification rejects invalid inputs', () => {
  it('rejects a tampered hybrid credential', async () => {
    const { signer, edJwk, mldsaMultikey } = await newRobotSigner();
    const signed = await signRobotPostQuantum(robotCredentialBody(), signer);
    // Tamper with the subject after signing.
    (signed.credentialSubject as Record<string, unknown>).serial = 'SN-999999';
    const ok = verifyRobotCredential(signed, kd(signed, edJwk), {
      mldsaPublicKey: mldsaMultikey,
    });
    expect(ok).toBe(false);
  });

  it('rejects a hybrid credential verified with the wrong ML-DSA-44 key', async () => {
    const { signer, edJwk } = await newRobotSigner();
    const other = await newRobotSigner();
    const signed = await signRobotPostQuantum(robotCredentialBody(), signer);
    const ok = verifyRobotCredential(signed, kd(signed, edJwk), {
      mldsaPublicKey: other.mldsaMultikey,
    });
    expect(ok).toBe(false);
  });

  it('returns false for a hybrid credential without an ML-DSA-44 key', async () => {
    const { signer, edJwk } = await newRobotSigner();
    const signed = await signRobotPostQuantum(robotCredentialBody(), signer);
    expect(verifyRobotCredential(signed, kd(signed, edJwk))).toBe(false);
  });
});

describe('post-quantum downgrade by extraction is rejected', () => {
  it('rejects a proof set stripped to its lone eddsa proof when the ML-DSA key is supplied', async () => {
    const { signer, edJwk, mldsaMultikey } = await newRobotSigner();
    const signed = await signRobotPostQuantum(robotCredentialBody(), signer);
    const proofs = signed.proof as Array<Record<string, unknown>>;
    const eddsaProof = proofs.find(
      (p) => p.cryptosuite === DATA_INTEGRITY_CRYPTOSUITE
    );
    // Attacker strips the proof set down to the standalone classical proof.
    const stripped = { ...signed, proof: eddsaProof } as Record<string, unknown>;
    expect(isPostQuantum(stripped)).toBe(false);

    // The caller supplied the ML-DSA key, so it requires the post-quantum
    // proof: the stripped classical credential must be rejected, never
    // silently accepted under Ed25519 alone.
    expect(
      verifyRobotCredential(stripped, kd(stripped, edJwk), {
        mldsaPublicKey: mldsaMultikey,
      })
    ).toBe(false);

    // Even with the opt-out, a known ML-DSA key requires the proof.
    expect(
      verifyRobotCredential(stripped, kd(stripped, edJwk), {
        mldsaPublicKey: mldsaMultikey,
        requirePostQuantum: false,
      })
    ).toBe(false);
    // Since 5.0 it is refused by default with no key too; only a caller that
    // opts out and passes no ML-DSA key accepts the classical credential.
    await withRealDefaults(async () => expect(verifyRobotCredential(stripped, kd(stripped, edJwk))).toBe(false));
    expect(verifyRobotCredential(stripped, kd(stripped, edJwk), { requirePostQuantum: false })).toBe(true);
  });
});

describe('classical robot credentials', () => {
  it('are refused by default and verify with the opt-out', async () => {
    const { signer, edPub } = await newRobotSigner();
    const classical = await signer.attachProof(robotCredentialBody());
    expect(isPostQuantum(classical)).toBe(false);
    await withRealDefaults(async () => expect(verifyRobotCredential(classical, kd(classical, edPub))).toBe(false));
    expect(verifyRobotCredential(classical, kd(classical, edPub), { requirePostQuantum: false })).toBe(true);
  });
});

describe('migration to post-quantum', () => {
  it('re-signs a classical credential under the hybrid cryptosuite', async () => {
    const { signer, edJwk, mldsaMultikey } = await newRobotSigner();
    const classical = await signer.attachProof(robotCredentialBody());
    expect(isPostQuantum(classical)).toBe(false);

    const migrated = await migrateToPostQuantum(classical, signer);
    expect(isPostQuantum(migrated)).toBe(true);
    const ok = verifyRobotCredential(migrated, kd(migrated, edJwk), {
      mldsaPublicKey: mldsaMultikey,
    });
    expect(ok).toBe(true);
  });
});
