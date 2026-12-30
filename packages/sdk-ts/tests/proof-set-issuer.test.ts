/**
 * TypeScript against test-vectors/proof-set/issuer.json (who a proof speaks
 * for). Every signature in the file is a real one. A proof set verifies only
 * when every proof in it names a key of the credential's issuer, in the
 * low-level checks as in the full one. The one-proof check answers for the
 * signature and the key it is given, whoever the issuer is.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import {
  Verifier,
  decodeMultikey,
  proofNamesIssuer,
  verifyDualProof,
  verifyProof,
  verifyProofSet,
} from '../src';
import { core } from '../src/core';
import { proofBoundToIssuer } from '../src/data-integrity';
import { verifyProofPortable } from '../src/data-integrity-portable';
import { verifyRobotPostQuantum } from '../src/robotics/pq';

type Obj = Record<string, unknown>;
interface SetCase {
  name: string;
  keys: string[];
  credential: Obj;
  valid: boolean;
  dual: boolean;
}

const VECTOR = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, '../../../test-vectors/proof-set/issuer.json'), 'utf-8'),
) as Obj;
const CASES = VECTOR.cases as SetCase[];
const SINGLE = VECTOR.singleCases as Array<{ name: string; credential: Obj; valid: boolean }>;

const raw = (name: string): Uint8Array => decodeMultikey(VECTOR[name] as string).rawKey;
const b64 = (key: Uint8Array): string => Buffer.from(key).toString('base64');
const edRaw = raw('publicKey');
const ed = crypto.createPublicKey({
  key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(edRaw).toString('base64url') },
  format: 'jwk',
});
const ml = raw('mldsa44PublicKey');
const slh = raw('slhdsa128PublicKey');

describe('a proof set speaks for the issuer it names', () => {
  test('the vector is the full one', () => {
    expect(CASES.length).toBeGreaterThanOrEqual(40);
    expect(SINGLE.length).toBeGreaterThanOrEqual(6);
  });

  for (const c of CASES) {
    const has = (suite: string): boolean => c.keys.includes(suite);
    test(c.name, async () => {
      const mlKey = has('mldsa44-jcs-2024') ? ml : undefined;
      const slhKey = has('slhdsa128-jcs-2024') ? slh : undefined;
      expect(verifyProofSet(c.credential, ed, { mldsa44PublicKey: mlKey, slhdsa128PublicKey: slhKey })).toBe(c.valid);
      expect(verifyDualProof(c.credential, ed, ml)).toBe(c.dual);
      expect(verifyRobotPostQuantum(c.credential, ed, ml)).toBe(c.dual);

      // The core's own calls, which a browser uses, give the same answer.
      const text = JSON.stringify(c.credential);
      expect(core().verifyProofSet(text, b64(edRaw), mlKey && b64(mlKey), slhKey && b64(slhKey))).toBe(c.valid);
      expect(core().verifyDual(text, b64(edRaw), b64(ml))).toBe(c.dual);

      // So does the full check.
      const full = await Verifier.verify(c.credential, VECTOR.publicKey as string, 30, {
        now: VECTOR.now as string,
        replayStore: false,
        ...(mlKey ? { mldsa44PublicKey: VECTOR.mldsa44PublicKey as string } : {}),
        ...(slhKey ? { slhdsa128PublicKey: VECTOR.slhdsa128PublicKey as string } : {}),
      });
      expect(full.valid, full.reason).toBe(c.valid);
    });
  }
});

describe('the one-proof check answers for the signature', () => {
  for (const c of SINGLE) {
    test(c.name, () => {
      expect(verifyProof(c.credential, ed)).toBe(c.valid);
      expect(verifyProofPortable(c.credential, edRaw)).toBe(c.valid);
      expect(core().verifyProof(JSON.stringify(c.credential), b64(edRaw))).toBe(c.valid);
    });
  }
});

describe('proofBoundToIssuer is the rule every member of a set follows', () => {
  const did = 'did:web:agent.example';
  const good = { verificationMethod: `${did}#key-1`, proofPurpose: 'assertionMethod' };
  test('a proof for assertionMethod that names the issuer', () => {
    expect(proofBoundToIssuer(good, did)).toBe(true);
    expect(proofNamesIssuer(good, did)).toBe(true);
  });
  const refused: Array<[string, unknown, unknown]> = [
    ['made for authentication', { ...good, proofPurpose: 'authentication' }, did],
    ['made for no purpose', { verificationMethod: good.verificationMethod }, did],
    ['naming another DID', { ...good, verificationMethod: 'did:web:other.example#key-1' }, did],
    ['with no method', { proofPurpose: 'assertionMethod' }, did],
    ['a list', [good], did],
    ['null', null, did],
    ['with an issuer that is no text', good, [did]],
    ['with an issuer that is not a DID', { ...good, verificationMethod: 'https://a.example#key-1' }, 'https://a.example'],
    ['with the issuer "did:"', { ...good, verificationMethod: 'did:#key-1' }, 'did:'],
    ['with an empty issuer', { ...good, verificationMethod: '#key-1' }, ''],
    ['with a method that is not valid Unicode', { ...good, verificationMethod: `${did}#key-1\ud800` }, did],
    ['with a purpose that is not valid Unicode', { ...good, proofPurpose: 'assertionMethod\ud800' }, did],
    ['with a suite that is not valid Unicode', { ...good, cryptosuite: 'eddsa-jcs-2022\ud800' }, did],
    ['with an issuer that is not valid Unicode', { ...good, verificationMethod: `${did}\ud800#key-1` }, `${did}\ud800`],
  ];
  for (const [name, proof, issuer] of refused) {
    test(`refused: ${name}`, () => {
      expect(proofBoundToIssuer(proof, issuer)).toBe(false);
    });
  }
  test('a method or issuer that is not valid Unicode names no issuer', () => {
    expect(proofNamesIssuer({ verificationMethod: `${did}#key-1\ud800` }, did)).toBe(false);
    expect(proofNamesIssuer({ verificationMethod: `${did}#key-1` }, `${did}\ud800`)).toBe(false);
  });
});
