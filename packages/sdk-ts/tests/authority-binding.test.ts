/**
 * Authority state by reference (TypeScript side): the shared vector's
 * issuer_binding_cases and digest_cases, the live pass authority-fields rule
 * and the attached-state reasons. The Python, Rust and Go suites read the
 * same vector.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import { describe, expect, it } from 'vitest';

import {
  AUTHORITY_ISSUER_UNTRUSTED,
  AUTHORITY_STATE_DIGEST_MISMATCH,
  AUTHORITY_STATE_MISSING,
  LIVE_PASS_AUTHORITY_FIELDS,
  authorityStateDigest,
  checkAttachedAuthorityState,
  signAuthorityState,
  trustedAuthorityKeys,
  verifyAuthorityState,
  verifyAuthorityStateBound,
  livePassAuthority,
  livePassAuthorityEpoch,
  livePassAuthorityProblem,
  EMPTY_TRUSTED_AUTHORITIES,
} from '../src/authority-state';
import { encodeEd25519Public } from '../src/multikey';

const vector = JSON.parse(
  fs.readFileSync(path.join(__dirname, '../../../test-vectors/authority-state/vector.json'), 'utf8')
);
const binding = vector.issuer_binding_cases;
const trustedB64: Record<string, string> = binding.trusted_authorities;
const trusted = trustedAuthorityKeys(
  Object.fromEntries(Object.entries(trustedB64).map(([did, k]) => [did, new Uint8Array(Buffer.from(k, 'base64'))]))
);
const caseText = (name: string): string =>
  binding.cases.find((c: { name: string }) => c.name === name).credential_text;

describe('an empty trusted-authority list (shared vector)', () => {
  it('has the two shared cases', () => expect(binding.empty_trusted_cases).toHaveLength(2));
  for (const c of binding.empty_trusted_cases) {
    it(c.name, () => {
      expect(c.expected_error).toBe(true);
      expect(() => trustedAuthorityKeys(c.trusted_authorities)).toThrow(EMPTY_TRUSTED_AUTHORITIES);
      for (const empty of [c.trusted_authorities, new Map()]) {
        expect(() =>
          verifyAuthorityStateBound(c.credential_text, { trustedAuthorities: empty }, binding.now, binding.skew)
        ).toThrow(EMPTY_TRUSTED_AUTHORITIES);
        expect(() => checkAttachedAuthorityState(c.credential_text, empty, null, null, binding.now, 30)).toThrow(
          EMPTY_TRUSTED_AUTHORITIES
        );
      }
    });
  }
});

describe('issuer binding (shared vector)', () => {
  it('has the four shared cases', () => expect(binding.cases).toHaveLength(4));
  for (const c of binding.cases) {
    it(c.name, () => {
      const p = verifyAuthorityStateBound(c.credential_text, { trustedAuthorities: trusted }, binding.now, binding.skew);
      expect(p !== null).toBe(c.expected_valid);
      // The base64 map form gives the same verdict.
      const q = verifyAuthorityStateBound(
        c.credential_text,
        { trustedAuthorities: Object.fromEntries(Object.entries(trustedB64).map(([d, k]) => [d, new Uint8Array(Buffer.from(k, 'base64'))])) },
        binding.now,
        binding.skew
      );
      expect(q !== null).toBe(c.expected_valid);
    });
  }
  it('the forged state fails under an expected issuer either way', () => {
    const forged = caseText('signed_by_another_trusted_authority');
    for (const did of ['did:web:treasury.example.com', 'did:web:audit.example.com']) {
      expect(
        verifyAuthorityStateBound(forged, { publicKey: trusted.get(did)!, issuerDid: did }, binding.now, 30)
      ).toBeNull();
    }
    expect(() => verifyAuthorityStateBound(forged, { trustedAuthorities: trusted }, binding.now, 121)).toThrow();
  });
});

describe('authority state digest (shared vector)', () => {
  const cases = vector.digest_cases.cases;
  it('has the four shared cases', () => expect(cases).toHaveLength(4));
  for (const c of cases) {
    it(c.name, () => {
      if (c.expected_error) expect(() => authorityStateDigest(c.credential_text)).toThrow();
      else expect(authorityStateDigest(c.credential_text)).toBe(c.expected_digest);
    });
  }
  it('digests the parsed credential the same way and refuses nested duplicates', () => {
    expect(authorityStateDigest(vector.signed_credential)).toBe(cases[0].expected_digest);
    const nested = cases[0].credential_text.replace(
      '"status":"active"',
      '"status":"active","st\\u0061tus":"revoked"'
    );
    expect(nested).not.toBe(cases[0].credential_text);
    expect(() => authorityStateDigest(nested)).toThrow();
    expect(verifyAuthorityStateBound(nested, { trustedAuthorities: trusted }, binding.now, 30)).toBeNull();
    expect(() => authorityStateDigest('[]')).toThrow();
  });
});

function didKeyState(issuerSeed: number, signerSeed: number) {
  const priv = (n: number) =>
    crypto.createPrivateKey({
      key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, n)]),
      format: 'der',
      type: 'pkcs8',
    });
  const pub = crypto.createPublicKey(priv(issuerSeed));
  const raw = Buffer.from(pub.export({ format: 'jwk' }).x as string, 'base64url');
  const did = 'did:key:' + encodeEd25519Public(new Uint8Array(raw));
  const cred = signAuthorityState(
    {
      issuerDid: did,
      authorityEpoch: 9,
      status: 'active',
      validFrom: '2026-07-26T10:00:00Z',
      validUntil: '2026-07-26T10:05:00Z',
      credentialId: 'urn:uuid:22222222-2222-4222-8222-222222222222',
      subjectDid: 'did:web:agent.example',
    },
    { privateKey: priv(signerSeed), verificationMethod: `${did}#key-1`, created: new Date('2026-07-26T10:00:00Z') } as never
  );
  return { cred, did, pub, other: crypto.createPublicKey(priv(signerSeed)) };
}

describe('did:key issuers', () => {
  const now = '2026-07-26T10:02:00Z';
  it('verify only under their own key', () => {
    const own = didKeyState(3, 3);
    const forged = didKeyState(3, 4);
    expect(verifyAuthorityState(own.cred as never, own.pub, now, 30).proofValid).toBe(true);
    expect(verifyAuthorityState(forged.cred as never, forged.other, now, 30).proofValid).toBe(false);
    const p = verifyAuthorityStateBound(own.cred as never, {}, now, 30);
    expect(p).toMatchObject({ issuerDid: own.did, subjectDid: 'did:web:agent.example', authorityEpoch: 9 });
    expect(verifyAuthorityStateBound(forged.cred as never, { publicKey: forged.other }, now, 30)).toBeNull();
    expect(verifyAuthorityStateBound(own.cred as never, { trustedAuthorities: [own.did] }, now, 30)).not.toBeNull();
    expect(() => trustedAuthorityKeys({ [own.did]: forged.other })).toThrow();
    expect(() => trustedAuthorityKeys({ treasury: own.pub })).toThrow();
    expect(() => trustedAuthorityKeys(['did:web:x'])).toThrow();
    expect(() => trustedAuthorityKeys({ 'did:web:x': new Uint8Array([1, 2, 3]) })).toThrow();
    expect(verifyAuthorityStateBound(own.cred as never, { issuerDid: 'did:web:other' }, now, 30)).toBeNull();
    expect(verifyAuthorityStateBound(vector.signed_credential, {}, now, 30)).toBeNull();
  });
});

const livePassWith = (fields: Record<string, unknown>) => ({
  credentialSubject: { id: 'did:web:agent.example', decayLambda: 0.001, ...fields },
});

describe('live pass authority fields', () => {
  const full = {
    authorityStateDigest: 'uEiCz45BPZlHi8r-QKCcK_ioMl9mMNbbVdY2lhmvY1s4FjA',
    authorityEpoch: 5,
    authorityStatus: 'active',
    authorityIssuer: 'did:web:treasury.example.com',
  };
  it('are all or nothing; a lone epoch counts as none', () => {
    expect(livePassAuthority(livePassWith(full))).toEqual({
      digest: full.authorityStateDigest,
      epoch: 5,
      status: 'active',
      issuer: 'did:web:treasury.example.com',
    });
    const lone = livePassWith({ authorityEpoch: 42 });
    expect(livePassAuthorityProblem(lone.credentialSubject)).toBeNull();
    expect(livePassAuthority(lone)).toBeNull();
    expect(livePassAuthorityEpoch(lone)).toBeNull();
    for (const drop of LIVE_PASS_AUTHORITY_FIELDS) {
      const part: Record<string, unknown> = { ...full };
      delete part[drop];
      expect(livePassAuthorityProblem(livePassWith(part).credentialSubject)).toBe(
        'the authority fields must be all present or all absent'
      );
      expect(livePassAuthority(livePassWith(part))).toBeNull();
    }
    for (const name of ['authorityStateDigest', 'authorityStatus', 'authorityIssuer']) {
      for (const bad of ['', 5, null]) {
        expect(livePassAuthorityProblem(livePassWith({ ...full, [name]: bad }).credentialSubject)).toBe(
          `${name} must be a non-empty string`
        );
      }
    }
  });
});

describe('attached authority state', () => {
  const good = caseText('own_issuer_own_key');
  const digest = authorityStateDigest(good);
  const caller = 'did:web:treasury.example.com';
  const recorded = {
    authorityStateDigest: digest,
    authorityEpoch: 5,
    authorityStatus: 'active',
    authorityIssuer: 'did:web:treasury.example.com',
  };
  const check = (state: unknown, livePass: unknown, who: string | null = caller) =>
    checkAttachedAuthorityState(state as never, trusted, livePass, who, binding.now, 30);
  it('verifies and matches the live pass', () => {
    const v = check(good, livePassWith(recorded));
    expect(v.ok).toBe(true);
    expect(v.passport?.authorityEpoch).toBe(5);
    expect(check(JSON.parse(good), livePassWith(recorded)).ok).toBe(true);
  });
  it('gives the shared reasons', () => {
    expect(check(null, livePassWith(recorded)).reason).toBe(AUTHORITY_STATE_MISSING);
    expect(check(caseText('untrusted_issuer'), livePassWith(recorded)).reason).toBe(AUTHORITY_ISSUER_UNTRUSTED);
    expect(check(caseText('signed_by_another_trusted_authority'), livePassWith(recorded)).reason).toBe(
      AUTHORITY_STATE_MISSING
    );
    expect(check(good, livePassWith(recorded), 'did:web:someone.else').reason).toBe(AUTHORITY_STATE_MISSING);
    expect(check(good, livePassWith(recorded), null).reason).toBe(AUTHORITY_STATE_MISSING);
    expect(
      check(good, livePassWith({ ...recorded, authorityStateDigest: 'uEiAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }))
        .reason
    ).toBe(AUTHORITY_STATE_DIGEST_MISMATCH);
    expect(check(good, livePassWith({ ...recorded, authorityIssuer: 'did:web:audit.example.com' })).reason).toBe(
      AUTHORITY_STATE_DIGEST_MISMATCH
    );
    expect(check(good, livePassWith({ authorityEpoch: 5 })).reason).toBe(AUTHORITY_STATE_DIGEST_MISMATCH);
    expect(check(good, null).reason).toBe(AUTHORITY_STATE_DIGEST_MISMATCH);
    expect(check(good.slice(0, -1) + ',"id":"urn:x"}', livePassWith(recorded)).reason).toBe(AUTHORITY_STATE_MISSING);
    expect([AUTHORITY_STATE_MISSING, AUTHORITY_STATE_DIGEST_MISMATCH, AUTHORITY_ISSUER_UNTRUSTED]).toEqual([
      'authority_state_missing',
      'authority_state_digest_mismatch',
      'authority_issuer_untrusted',
    ]);
  });
});
