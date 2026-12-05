/**
 * did:key key names and the proof @context.
 *
 * A did:key signer names its key with the key value as the fragment
 * (did:key:<mb>#<mb>). Verifiers accept that name and the earlier #key-1, and
 * refuse any other fragment or none. A proof carries a copy of the document's
 * @context; a proof without it verifies as before, and a proof @context the
 * document's does not start with is refused.
 */

import * as crypto from 'crypto';

import { describe, expect, it } from 'vitest';

import { Signer, Verifier, generateIdentity } from '../src';
import { buildProof, proofNamesIssuer, signerVerificationMethod, verifyProof } from '../src/data-integrity';
import { generateMLDSA44KeyPair, verifyDualProof } from '../src/data-integrity-hybrid';

const INTENT = { action: 'read', target: 'users', resource: 'https://api.example.com/v1/users' };

async function didKeySigner(): Promise<{ signer: Signer; did: string; mb: string; key: crypto.KeyObject; publicKeyJwk: string }> {
  const keys = await generateIdentity();
  const mb = keys.publicKeyMultikey;
  const did = `did:key:${mb}`;
  const signer = new Signer({ privateKey: keys.privateKeyJwk, did });
  const key = crypto.createPrivateKey({ key: JSON.parse(keys.privateKeyJwk) as crypto.JsonWebKey, format: 'jwk' });
  return { signer, did, mb, key, publicKeyJwk: keys.publicKeyJwk };
}

function resigned(cred: Record<string, unknown>, key: crypto.KeyObject, verificationMethod: string, dropContext = false) {
  const { proof: _old, ...unsigned } = cred;
  const proof = buildProof(unsigned, { privateKey: key, verificationMethod, created: new Date() }) as unknown as Record<
    string,
    unknown
  >;
  if (dropContext) delete proof['@context'];
  return { ...unsigned, proof };
}

describe('did:key key names', () => {
  it('a did:key signer names its key by its value; did:web keeps #key-1', () => {
    const mb = 'z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
    expect(signerVerificationMethod(`did:key:${mb}`)).toBe(`did:key:${mb}#${mb}`);
    expect(signerVerificationMethod('did:web:agent.example.com')).toBe('did:web:agent.example.com#key-1');
  });

  it('proofNamesIssuer accepts exactly the two names for an Ed25519 proof', () => {
    const mb = 'z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
    const other = 'z6MkmtWtY63GQVBrpMyRJWEzsnxfsGkemu6CtMDwGTv4RYj2';
    const did = `did:key:${mb}`;
    const ed = (vm: string) => ({ cryptosuite: 'eddsa-jcs-2022', verificationMethod: vm });
    expect(proofNamesIssuer(ed(`${did}#${mb}`), did)).toBe(true);
    expect(proofNamesIssuer(ed(`${did}#key-1`), did)).toBe(true);
    expect(proofNamesIssuer(ed(`${did}#${other}`), did)).toBe(false);
    expect(proofNamesIssuer(ed(`${did}#primary`), did)).toBe(false);
    expect(proofNamesIssuer(ed(did), did)).toBe(false);
    expect(proofNamesIssuer(ed(`did:key:${other}#${other}`), did)).toBe(false);
    // Post-quantum proofs keep #key-2.
    expect(proofNamesIssuer({ cryptosuite: 'mldsa44-jcs-2024', verificationMethod: `${did}#key-2` }, did)).toBe(true);
  });

  it('a signed did:key credential names the key value and verifies', async () => {
    const { signer, did, mb } = await didKeySigner();
    const cred = (await signer.sign({ intent: INTENT })) as unknown as Record<string, unknown>;
    const proof = cred.proof as Record<string, unknown>;
    expect(proof.verificationMethod).toBe(`${did}#${mb}`);
    const out = await Verifier.verify(cred, undefined, 30, { trustedRoots: [did], replayStore: false });
    expect(out.isValid).toBe(true);
  });

  it('the earlier #key-1 name and the earlier form verify; other names are refused', async () => {
    const { signer, did, key, publicKeyJwk } = await didKeySigner();
    const cred = (await signer.sign({ intent: INTENT })) as unknown as Record<string, unknown>;
    const check = async (c: Record<string, unknown>) =>
      (await Verifier.verify(c, publicKeyJwk, 30, { trustedRoots: [did], replayStore: false })).isValid;
    expect(await check(resigned(cred, key, `${did}#key-1`))).toBe(true);
    // Signed before this release: #key-1 and no proof @context.
    expect(await check(resigned(cred, key, `${did}#key-1`, true))).toBe(true);
    const other = (await generateIdentity()).publicKeyMultikey;
    expect(await check(resigned(cred, key, `${did}#${other}`))).toBe(false);
    expect(await check(resigned(cred, key, `${did}#primary`))).toBe(false);
    expect(await check(resigned(cred, key, did))).toBe(false);
  });
});

describe('proof @context', () => {
  it('a proof carries a copy of the document @context and verifies with or without it', async () => {
    const { signer, publicKeyJwk } = await didKeySigner();
    const cred = (await signer.sign({ intent: INTENT })) as unknown as Record<string, unknown>;
    const proof = cred.proof as Record<string, unknown>;
    expect(proof['@context']).toEqual(cred['@context']);
    const pub = crypto.createPublicKey({ key: JSON.parse(publicKeyJwk) as crypto.JsonWebKey, format: 'jwk' });
    expect(verifyProof(cred, pub)).toBe(true);
    const { '@context': _ctx, ...older } = proof;
    expect(verifyProof({ ...cred, proof: older }, pub)).toBe(true);
  });

  it('a tampered proof @context fails', async () => {
    const { signer, publicKeyJwk } = await didKeySigner();
    const cred = (await signer.sign({ intent: INTENT })) as unknown as Record<string, unknown>;
    const pub = crypto.createPublicKey({ key: JSON.parse(publicKeyJwk) as crypto.JsonWebKey, format: 'jwk' });
    const ctx = cred['@context'] as string[];
    for (const bad of [['https://other.example'], [...ctx].reverse(), [...ctx, 'https://x.example']]) {
      const tampered = { ...cred, proof: { ...(cred.proof as object), '@context': bad } };
      let ok: boolean;
      try {
        ok = verifyProof(tampered, pub);
      } catch {
        ok = false;
      }
      expect(ok).toBe(false);
    }
  });

  it('a did:key proof set with @context verifies, and tampering a member context fails', async () => {
    const keys = await generateIdentity();
    const did = `did:key:${keys.publicKeyMultikey}`;
    const ml = generateMLDSA44KeyPair();
    const signer = new Signer({ privateKey: keys.privateKeyJwk, did, mldsa44Key: ml });
    const cred = (await signer.signHybrid({ intent: INTENT })) as unknown as Record<string, unknown>;
    const proofs = cred.proof as Array<Record<string, unknown>>;
    expect(proofs[0].verificationMethod).toBe(`${did}#${keys.publicKeyMultikey}`);
    expect(proofs[1].verificationMethod).toBe(`${did}#key-2`);
    for (const p of proofs) expect(p['@context']).toEqual(cred['@context']);
    const pub = crypto.createPublicKey({ key: JSON.parse(keys.publicKeyJwk) as crypto.JsonWebKey, format: 'jwk' });
    expect(verifyDualProof(cred, pub, ml.publicKey)).toBe(true);
    for (const i of [0, 1]) {
      const bad = proofs.map((p, j) => (j === i ? { ...p, '@context': ['https://other.example'] } : p));
      let ok: boolean;
      try {
        ok = verifyDualProof({ ...cred, proof: bad }, pub, ml.publicKey);
      } catch {
        ok = false;
      }
      expect(ok).toBe(false);
    }
  });
});
