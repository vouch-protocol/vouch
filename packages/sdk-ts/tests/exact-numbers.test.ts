/**
 * Whole numbers in a signed document (test-vectors/exact-numbers): signing and
 * verifying refuse one outside the 64-bit range, with one message, and the
 * canonical form alone still follows RFC 8785.
 */

import { createPrivateKey, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { voucherAuthorityProblem } from '../src/authority-state';
import { core, toJsonText, WholeNumberError } from '../src/core';
import { assertionKey, publishesMlDsa44Key } from '../src/did-resolve';
import { buildProof, hashData, verifyProof } from '../src/data-integrity';
import { buildProofPortable, verifyProofPortable } from '../src/data-integrity-portable';
import { grantDigest } from '../src/grant-chain';
import { callResource } from '../src/guard/engine';
import { checkIntentFreshness } from '../src/intent-freshness';
import { canonicalizeExact, canonicalizeToString } from '../src/jcs';
import { decodePassport, verifyPassport } from '../src/robotics/passport';
import { evaluateTrust, verifySessionVoucher } from '../src/session-voucher';
import { Signer } from '../src/signer';
import { verifyStatus } from '../src/status-list';
import { resourceProblem } from '../src/template';
import { verify } from '../src/verifier';

interface Case {
  name: string;
  document: string;
  unsigned: string;
  accepted: boolean;
  message?: string;
  proofOnly?: boolean;
  /** JavaScript reads this accepted text as a number it writes as a whole number. */
  plainNumberMessage?: string;
}

const vector = JSON.parse(
  readFileSync(join(__dirname, '../../../test-vectors/exact-numbers/vector.json'), 'utf8'),
) as {
  publicKeyB64: string;
  publicKeyMultibase: string;
  seedB64: string;
  verificationMethod: string;
  cases: Case[];
  passportUris: Array<{ name: string; uri: string; accepted: boolean; message?: string }>;
};

const OUT_OF_RANGE = /is outside the 64-bit range, so it has no exact JSON reading/;

const seed = Buffer.from(vector.seedB64, 'base64');
const rawPublic = new Uint8Array(Buffer.from(vector.publicKeyB64, 'base64'));
const x = Buffer.from(rawPublic).toString('base64url');
const publicKey = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x }, format: 'jwk' });
const privateKey = createPrivateKey({
  key: { kty: 'OKP', crv: 'Ed25519', x, d: seed.toString('base64url') },
  format: 'jwk',
});
const verificationMethod = vector.verificationMethod;
const did = verificationMethod.split('#')[0];

type Doc = Record<string, unknown>;

/** The document with every long whole number as a bigint, so none is rounded. */
function exactly(text: string): Doc {
  const marked = text.replace(/(?<=[:,[])-?\d{17,}(?=[,\]}])/g, '"@$&"');
  return JSON.parse(marked, (_key, v) =>
    typeof v === 'string' && /^@-?\d+$/.test(v) ? BigInt(v.slice(1)) : v,
  ) as Doc;
}

const signers: Array<(doc: Doc) => unknown> = [
  (doc) => buildProof(doc, { privateKey, verificationMethod }),
  (doc) => buildProofPortable(doc, { rawPrivateKey: new Uint8Array(seed), verificationMethod }),
  (doc) => hashData(doc, { type: 'DataIntegrityProof', cryptosuite: 'eddsa-jcs-2022' }),
];

describe('whole numbers in a signed document', () => {
  it.each(vector.cases)('$name', async (c) => {
    // The core, on the text as it was received.
    const request = `{"op":"verify","publicKey":"${vector.publicKeyB64}","document":${c.document}}`;
    const document = exactly(c.document);
    if (c.accepted) {
      expect(JSON.parse(core().proofRules(request))).toEqual({ valid: true });
      if (c.plainNumberMessage) {
        // JSON.parse keeps 1e+20 and 100000000000000000000 as one number, and
        // JavaScript writes it as the whole number: the text is accepted, and
        // the value read from it is refused.
        const plain = c.plainNumberMessage;
        expect(() => verifyProof(document, publicKey)).toThrow(plain);
        expect(() => verifyProofPortable(document, rawPublic)).toThrow(plain);
        for (const sign of signers) expect(() => sign(exactly(c.unsigned))).toThrow(plain);
        return;
      }
      expect(verifyProof(document, publicKey)).toBe(true);
      expect(verifyProofPortable(document, rawPublic)).toBe(true);
      for (const sign of signers) expect(() => sign(exactly(c.unsigned))).not.toThrow();
      return;
    }
    const message = c.message as string;
    expect(() => core().proofRules(request)).toThrow(message);
    expect(() => verifyProof(document, publicKey)).toThrow(message);
    expect(() => verifyProofPortable(document, rawPublic)).toThrow(message);
    if (!c.proofOnly) {
      for (const sign of signers) expect(() => sign(exactly(c.unsigned))).toThrow(message);
    }
    expect((await verify(c.document, undefined, { trustedRoots: [did] })).isValid).toBe(false);
    // Read with JSON.parse, the number is rounded to a double. It is still
    // refused, with the digits of that double.
    const plain = JSON.parse(c.document) as Doc;
    expect(() => verifyProof(plain, publicKey)).toThrow(OUT_OF_RANGE);
    expect(() => verifyProofPortable(plain, rawPublic)).toThrow(OUT_OF_RANGE);
    if (!c.proofOnly) {
      for (const sign of signers) expect(() => sign(JSON.parse(c.unsigned) as Doc)).toThrow(OUT_OF_RANGE);
    }
  });

  it.each(vector.passportUris)('a passport URI: $name', (p) => {
    if (p.accepted) {
      expect(typeof decodePassport(p.uri)).toBe('object');
      return;
    }
    expect(() => decodePassport(p.uri)).toThrow(p.message as string);
    expect(verifyPassport(p.uri, publicKey).ok).toBe(false);
  });

  it('takes the numbers JavaScript itself writes as whole numbers the same way', () => {
    // JSON.parse keeps 100000000000000000001 as the double 1e20. A JavaScript
    // number that is a whole number past 64 bits is refused, as Signer.sign
    // and every other call that signs or verifies a document refuse it.
    const doc = (n: number): Doc => ({ '@context': ['https://www.w3.org/ns/credentials/v2'], n });
    for (const n of [2 ** 64, 1e20, -(2 ** 64), 1e21, 1.5e300, -1e300]) {
      expect(() => signers[0](doc(n))).toThrow(OUT_OF_RANGE);
    }
    expect(() => signers[0](doc(1e21))).toThrow('the whole number 1000000000000000000000 is outside');
    expect(() => signers[0](doc(2 ** 64))).toThrow('the whole number 18446744073709552000 is outside');
    for (const n of [2 ** 53 - 1, 1.5, -1e-7, 1.5e-300]) {
      const d = doc(n);
      expect(verifyProof({ ...d, proof: signers[0](d) }, publicKey)).toBe(true);
    }
  });

  it('gives the message Signer.sign gives', async () => {
    const jwk = JSON.stringify({ kty: 'OKP', crv: 'Ed25519', x, d: seed.toString('base64url') });
    const signer = new Signer({ privateKey: jwk, did });
    await expect(
      (async () =>
        signer.sign({
          intent: { action: 'pay', target: 'bank', resource: 'pay/bob', amount: 1e20 },
        }))(),
    ).rejects.toThrow('the whole number 100000000000000000000 is outside the 64-bit range');
  });

  describe('a document read with JSON.parse', () => {
    // JSON.parse keeps a long amount only as a double, and JSON.stringify
    // writes 1e21 as "1e+21", which the core reads as a double too. So every
    // call that signs or verifies a document refuses such a whole number.
    const wide = '{"action":"pay","target":"bank","resource":"bank/acct/1","amount":1000000000000000000001}';
    const message = 'the whole number 1000000000000000000000 is outside the 64-bit range';

    /** A credential the core signed with the double 1e+21 in its text. */
    function signedWithAnExponent(): string {
      const body =
        `{"issuer":"${did}","intent":{"action":"pay","target":"bank","resource":"bank/acct/1","amount":1e+21},` +
        `"now":"${new Date().toISOString()}","validSeconds":300,"ed25519Seed":"${vector.seedB64}"}`;
      const text = core().issueCredential(body);
      expect(text).toContain('1e+21');
      return text;
    }

    it('is refused by Signer.sign', async () => {
      const jwk = JSON.stringify({ kty: 'OKP', crv: 'Ed25519', x, d: seed.toString('base64url') });
      const signer = new Signer({ privateKey: jwk, did });
      await expect(signer.sign({ intent: JSON.parse(wide) })).rejects.toThrow(message);
    });

    it('is refused by verify when an amount was edited past what a double keeps', async () => {
      const text = signedWithAnExponent();
      const options = { trustedRoots: [did], replayStore: false as const };
      expect((await verify(text, undefined, options)).isValid).toBe(true);
      const edited = text.replace('1e+21', '1000000000000000000007');
      expect((await verify(edited, undefined, options)).isValid).toBe(false);
      const parsed = await verify(JSON.parse(edited), undefined, options);
      expect(parsed.isValid).toBe(false);
      expect(parsed.error).toBe('the credential is malformed (Error)');
      // The same double, read from the text that was signed, is refused too.
      expect((await verify(JSON.parse(text), undefined, options)).isValid).toBe(false);
    });

    it('is refused by the reasoned action, status list and voucher checks', () => {
      const credential = JSON.parse(`{"credentialSubject":{"intent":${wide}}}`);
      expect(() =>
        checkIntentFreshness(credential, { lastPulse: '2026-12-24T00:00:00Z', agentPublicKey: rawPublic }),
      ).toThrow(message);
      const entry = {
        type: 'BitstringStatusListEntry',
        statusPurpose: 'revocation',
        statusListIndex: '0',
        statusListCredential: 'https://status.example.com/lists/1',
      };
      expect(() => verifyStatus({ credentialStatus: { ...entry, n: 1e21 }, statusListCredential: {} })).toThrow(message);
      expect(() => verifyStatus({ credentialStatus: entry, statusListCredential: { n: 1e21 } })).toThrow(message);
      const voucher = JSON.parse(`{"credentialSubject":{"initialTrust":1,"decayLambda":0,"n":1000000000000000000001}}`);
      expect(verifySessionVoucher(voucher, { [did]: null }).ok).toBe(false);
      expect(() => evaluateTrust(voucher, 0.5)).toThrow(message);
    });

    it('keeps a grant digest over the text JavaScript writes', () => {
      expect(grantDigest({ n: 1e21 })).toMatch(/^u/);
    });
  });

  it('refuses a tool call whose amount differs only past 64 bits', () => {
    // JSON.parse reads both amounts as the same double: the call is refused,
    // so no credential covers both.
    for (const text of ['{"amount":100000000000000000001,"to":"bob"}', '{"amount":100000000000000000007,"to":"bob"}']) {
      const args = JSON.parse(text) as Doc;
      expect(() => callResource(args)).toThrow('the whole number 100000000000000000000 is outside the 64-bit range');
      // The template's refusal names the field, never the amount: it may be logged.
      expect(() => callResource(args, 'pay/{amount}')).toThrow(
        '{amount} holds a whole number outside the 64-bit range, which has no exact JSON reading: write it as text',
      );
      expect(() => callResource(exactly(text), 'pay/{amount}')).toThrow(/^(?!.*\d{6}).*$/);
      expect(() => callResource(exactly(text))).toThrow(/the whole number 10000000000000000000[17] is outside/);
    }
    expect(callResource({ amount: BigInt('18446744073709551615') })).toBe('{"amount":18446744073709551615}');
    expect(callResource({ amount: BigInt('18446744073709551615') }, 'pay/{amount}')).toBe('pay/18446744073709551615');
    expect(callResource({ amount: '100000000000000000001' })).not.toBe(callResource({ amount: '100000000000000000007' }));
  });

  it('says what to fix when a call without a template holds such an amount', () => {
    let error: unknown;
    try {
      callResource({ amount: BigInt('100000000000000000007'), to: 'bob' });
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(WholeNumberError);
    expect(error).toBeInstanceOf(RangeError);
    const problem = resourceProblem(error);
    expect(problem).toBe(
      'WholeNumber: an argument holds a whole number outside the 64-bit range, which has no exact JSON reading: write it as text',
    );
    expect(problem).not.toMatch(/\d{6}/);
    expect(resourceProblem(new RangeError('the whole number 1 is outside'))).toBe('RangeError');
  });

  it('reads the key of a DID document that holds such a number where no rule looks', () => {
    const method = { id: `${did}#key-1`, type: 'Multikey', controller: did, publicKeyMultibase: vector.publicKeyMultibase };
    const plain: Doc = { id: did, verificationMethod: [method], assertionMethod: ['#key-1'] };
    const key = assertionKey(plain, did, `${did}#key-1`, 'Ed25519');
    for (const extra of [2 ** 64, 1e21, -(2 ** 64), BigInt(2) ** BigInt(64), [{ n: 1e30 }]]) {
      const service = [{ id: `${did}#s`, type: 'X', serviceEndpoint: 'https://a.example', max: extra }];
      for (const doc of [
        { ...plain, service },
        { ...plain, verificationMethod: [{ ...method, revokedAt: extra }] },
        JSON.parse(`{"__proto__":{"n":18446744073709551616},${JSON.stringify(plain).slice(1)}`) as Doc,
      ]) {
        expect(assertionKey(doc, did, `${did}#key-1`, 'Ed25519')).toEqual(key);
        expect(publishesMlDsa44Key(doc, did)).toBe(false);
      }
    }
    // A number where the rules want text is still refused, as before.
    expect(() => assertionKey({ ...plain, id: 2 ** 64 }, did, `${did}#key-1`, 'Ed25519')).toThrow(/^(?!.*64-bit)/);
  });

  it('names a problem with the authority fields whatever else the subject holds', () => {
    const problem = 'the authority fields must be all present or all absent';
    // Three of the four fields.
    const subject: Doc = { authorityEpoch: 1, authorityStatus: 'active', authorityIssuer: 'did:web:x' };
    expect(voucherAuthorityProblem(subject)).toBe(problem);
    expect(voucherAuthorityProblem({ ...subject, other: 1e21 })).toBe(problem);
  });

  it('reads a Number object as the number it holds', () => {
    // JSON.stringify unwraps such an object after the replacer sees it.
    const boxed = (n: number) => Object(n) as unknown;
    expect(() => toJsonText({ n: boxed(1e21) })).toThrow('the whole number 1000000000000000000000 is outside');
    expect(() => toJsonText([boxed(-(2 ** 64))])).toThrow(OUT_OF_RANGE);
    expect(() => canonicalizeExact({ n: boxed(2 ** 64) })).toThrow('the whole number 18446744073709552000 is outside');
    expect(() => callResource({ amount: boxed(1e20) })).toThrow(OUT_OF_RANGE);
    expect(() => toJsonText({ n: boxed(Number.NaN) })).toThrow('a number is not finite');
    expect(() => toJsonText({ s: Object('\ud800') })).toThrow('the text is not valid Unicode');
    expect(() => canonicalizeExact({ s: Object('\ud800') })).toThrow(RangeError);
    // Inside the range it is written as the number.
    expect(toJsonText({ n: boxed(5), s: Object('a'), b: Object(true) })).toBe('{"n":5,"s":"a","b":true}');
    expect(canonicalizeExact({ n: boxed(2 ** 53) })).toBe('{"n":9007199254740992}');
    // An object that only says it is a Number is an object.
    const fake = { [Symbol.toStringTag]: 'Number', n: 1 };
    expect(toJsonText({ f: fake })).toBe('{"f":{"n":1}}');
  });

  it('leaves the canonical form alone as RFC 8785 writes it', () => {
    expect(canonicalizeToString({ n: BigInt('100000000000000000001') })).toBe(
      '{"n":100000000000000000000}',
    );
  });
});
