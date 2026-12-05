/**
 * Which key a DID document gives a proof (src/did-resolve.ts), rule for rule
 * with the Python reference (vouch/did_web.py: DIDDocument.assertion_key,
 * _key_material and publishes_mldsa44_assertion_key). A did:web document and
 * a did:webvh state go through the same rules.
 *
 * The sixteen document cases at the top are the cross-language edge cases:
 * the same document must give the same key, refusal and post-quantum rule in
 * every language.
 */
import { describe, expect, it } from 'vitest';

import {
  assertionKey,
  DidResolutionError,
  ed25519KeyFromDocument,
  mldsa44KeyFromDocument,
  publishesMlDsa44Key,
} from '../src/did-resolve';
import { b58decode, b58encode, MLDSA44_PUB_PREFIX } from '../src/multikey';
import { mk, mldsa44Multikey, rawPublic } from './did-webvh-helpers';

type Obj = Record<string, unknown>;

const DID = 'did:web:issuer.example.com';
const KEY1 = DID + '#key-1';
const PQ = DID + '#key-pq';

function b64url(raw: Uint8Array): string {
  return Buffer.from(raw).toString('base64url');
}

/** The document every case edits: seed 100 under assertionMethod as Multikey. */
function doc(): Obj {
  return {
    '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/multikey/v1'],
    id: DID,
    verificationMethod: [{ id: KEY1, type: 'Multikey', controller: DID, publicKeyMultibase: mk(100) }],
    authentication: [KEY1],
    assertionMethod: [KEY1],
  };
}

function methods(d: Obj): Obj[] {
  return d.verificationMethod as Obj[];
}

function edJwk(alg?: string) {
  return (d: Obj) => {
    const vm = methods(d)[0];
    delete vm.publicKeyMultibase;
    vm.type = 'JsonWebKey2020';
    vm.publicKeyJwk = { kty: 'OKP', crv: 'Ed25519', x: b64url(rawPublic(100)), ...(alg ? { alg } : {}) };
  };
}

function pqMethod(extra: Obj = {}): Obj {
  return { id: PQ, type: 'Multikey', controller: DID, publicKeyMultibase: mldsa44Multikey(), ...extra };
}

/** Ed25519 for KEY1: true when the key is given, else the refusal's text. */
function edOutcome(d: Obj): true | string {
  try {
    ed25519KeyFromDocument(d, DID, KEY1);
    return true;
  } catch (e) {
    expect(e).toBeInstanceOf(DidResolutionError);
    return (e as Error).message;
  }
}

// [name, edit, Ed25519 key given for #key-1, the post-quantum proof required]
const CASES: Array<[string, (d: Obj) => void, boolean, boolean]> = [
  ['type-JsonWebKey2020-with-multibase', (d) => (methods(d)[0].type = 'JsonWebKey2020'), false, false],
  ['type-unknown-with-multibase', (d) => (methods(d)[0].type = 'X25519KeyAgreementKey2020'), false, false],
  ['type-missing', (d) => delete methods(d)[0].type, false, false],
  ['assertionMethod-a-string', (d) => (d.assertionMethod = KEY1), false, false],
  ['verificationMethod-an-object', (d) => (d.verificationMethod = methods(d)[0]), false, false],
  [
    'unrelated-duplicate-id',
    (d) => {
      const extra = { ...methods(d)[0], id: DID + '#key-2' };
      methods(d).push(extra, { ...extra });
    },
    true,
    false,
  ],
  [
    'mldsa-as-jwk-classical-cred',
    (d) => {
      const pub = b58decode(mldsa44Multikey().slice(1)).subarray(2);
      methods(d).push({ id: PQ, type: 'JsonWebKey', controller: DID, publicKeyJwk: { kty: 'AKP', alg: 'ML-DSA-44', pub: b64url(pub) } });
      (d.assertionMethod as string[]).push(PQ);
    },
    true,
    false,
  ],
  [
    'mldsa-prefix-short-key-classical-cred',
    (d) => {
      const pub = b58decode(mldsa44Multikey().slice(1)).subarray(2, 102);
      const short = 'z' + b58encode(Uint8Array.from([...MLDSA44_PUB_PREFIX, ...pub]));
      methods(d).push(pqMethod({ publicKeyMultibase: short }));
      (d.assertionMethod as string[]).push(PQ);
    },
    true,
    true,
  ],
  [
    'mldsa-listed-twice-classical-cred',
    (d) => {
      methods(d).push(pqMethod(), pqMethod());
      (d.assertionMethod as string[]).push(PQ);
    },
    true,
    true,
  ],
  ['mldsa-embedded-classical-cred', (d) => (d.assertionMethod as unknown[]).push(pqMethod()), true, true],
  [
    'mldsa-jwk2020-type-multibase-classical-cred',
    (d) => {
      methods(d).push(pqMethod({ type: 'JsonWebKey2020' }));
      (d.assertionMethod as string[]).push(PQ);
    },
    true,
    true,
  ],
  ['ed-jwk', edJwk(), true, false],
  ['ed-jwk-alg-ES256', edJwk('ES256'), false, false],
  ['ed-jwk-alg-EdDSA', edJwk('EdDSA'), true, false],
  [
    'ed-jwk-in-Multikey-type',
    (d) => {
      edJwk()(d);
      methods(d)[0].type = 'Multikey';
    },
    false,
    false,
  ],
  ['assertion-relative', (d) => (d.assertionMethod = ['#key-1']), true, false],
];

describe('the sixteen document edge cases', () => {
  it('are all here', () => {
    expect(CASES.length).toBe(16);
  });
  for (const [name, edit, keyGiven, pqRequired] of CASES) {
    it(name, () => {
      const d = doc();
      edit(d);
      expect(edOutcome(d) === true).toBe(keyGiven);
      expect(publishesMlDsa44Key(d, DID)).toBe(pqRequired);
    });
  }
});

describe('the assertion key rules, in order', () => {
  it('needs the document to be the DID own', () => {
    const d = { ...doc(), id: 'did:web:other.example.com' };
    expect(edOutcome(d)).toBe("the DID document's id is not the DID");
    expect(publishesMlDsa44Key({ ...doc(), id: 7 }, DID)).toBe(false);
  });

  it('needs the method to be the DID plus a fragment', () => {
    const d = doc();
    for (const ref of [DID, 'did:web:other.example.com#key-1', '', 7, null]) {
      expect(() => assertionKey(d, DID, ref, 'Ed25519')).toThrow('the verificationMethod is not a key of this DID');
    }
    expect(assertionKey(d, DID, '#key-1', 'Ed25519')).toEqual(rawPublic(100));
  });

  it('needs exactly one method with the id, embedded ones counted', () => {
    const d = doc();
    expect(() => assertionKey(d, DID, DID + '#key-9', 'Ed25519')).toThrow('the verificationMethod is not in the DID document');
    methods(d).push({ ...methods(d)[0] });
    expect(() => assertionKey(d, DID, KEY1, 'Ed25519')).toThrow(
      'the DID document lists the verificationMethod more than once'
    );
    const embedded = doc();
    (embedded.assertionMethod as unknown[]).push({ ...methods(embedded)[0], id: '#key-1' });
    expect(() => assertionKey(embedded, DID, KEY1, 'Ed25519')).toThrow('more than once');
  });

  it('needs the DID as the controller and the method under assertionMethod', () => {
    const d = doc();
    methods(d)[0].controller = 'did:web:other.example.com';
    expect(edOutcome(d)).toBe('the verificationMethod is not controlled by the DID');
    const e = doc();
    e.assertionMethod = [];
    expect(edOutcome(e)).toBe('the verificationMethod is not listed in assertionMethod');
    const embedded = doc();
    embedded.assertionMethod = [{ ...methods(embedded)[0] }];
    embedded.verificationMethod = [];
    expect(edOutcome(embedded)).toBe(true);
  });

  it('needs one kind of key material, allowed for the type', () => {
    const both = doc();
    methods(both)[0].publicKeyJwk = { kty: 'OKP', crv: 'Ed25519', x: b64url(rawPublic(100)) };
    expect(edOutcome(both)).toBe('the verificationMethod carries more than one key');
    const none = doc();
    delete methods(none)[0].publicKeyMultibase;
    expect(edOutcome(none)).toBe('the verificationMethod carries no public key');
    const legacy = doc();
    methods(legacy)[0].type = 'Ed25519VerificationKey2020';
    expect(edOutcome(legacy)).toBe(true);
    // A type that is not text is no known type.
    const listed = doc();
    methods(listed)[0].type = ['Multikey'];
    expect(edOutcome(listed)).toBe('a None verificationMethod cannot carry this key');
  });

  it('reads an ML-DSA-44 key only from a Multikey method', () => {
    const d = doc();
    methods(d).push(pqMethod());
    (d.assertionMethod as string[]).push(PQ);
    expect(mldsa44KeyFromDocument(d, DID, PQ).length).toBe(1312);
    expect(publishesMlDsa44Key(d, DID)).toBe(true);
    // The Ed25519 key is not an ML-DSA-44 key, and the other way round.
    expect(() => mldsa44KeyFromDocument(d, DID, KEY1)).toThrow('holds an Ed25519 key, not ML-DSA-44');
    expect(() => ed25519KeyFromDocument(d, DID, PQ)).toThrow('holds an ML-DSA-44 key, not Ed25519');
    const legacy = doc();
    methods(legacy).push(pqMethod({ type: 'Ed25519VerificationKey2020' }));
    (legacy.assertionMethod as string[]).push(PQ);
    expect(() => mldsa44KeyFromDocument(legacy, DID, PQ)).toThrow(
      "a 'Ed25519VerificationKey2020' verificationMethod cannot carry this key"
    );
  });

  it('holds a JWK to the signature rules', () => {
    const cases: Array<[Obj, string | true]> = [
      [{}, true],
      [{ alg: 'Ed25519' }, true],
      [{ use: 'sig', key_ops: ['verify'] }, true],
      [{ d: b64url(new Uint8Array(32)) }, 'the publicKeyJwk carries a private key'],
      [{ use: 'enc' }, 'the publicKeyJwk is not meant for signatures'],
      [{ key_ops: ['sign'] }, 'the publicKeyJwk is not meant for verifying signatures'],
      [{ key_ops: 'verify' }, 'the publicKeyJwk is not meant for verifying signatures'],
      [{ alg: 'ES256' }, 'the publicKeyJwk names another algorithm'],
      [{ crv: 'X25519' }, 'the publicKeyJwk is not an Ed25519 key'],
      [{ x: b64url(rawPublic(100)) + '=' }, 'the publicKeyJwk x is not a 32-byte base64url value'],
      [{ x: b64url(new Uint8Array(32)) }, 'Ed25519 public key is a small-order point'],
      // A private member that is not "d" is not looked at (as in the reference).
      [{ priv: 'x' }, true],
    ];
    for (const [change, outcome] of cases) {
      const d = doc();
      edJwk()(d);
      Object.assign(methods(d)[0].publicKeyJwk as Obj, change);
      expect(edOutcome(d)).toBe(outcome);
    }
    // The last character of x carries two unused bits: they must be zero.
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const raw = rawPublic(100);
    const x = b64url(raw);
    const twisted = x.slice(0, -1) + alphabet[alphabet.indexOf(x[42]) ^ 1];
    expect(Buffer.from(twisted, 'base64url').equals(Buffer.from(raw))).toBe(true);
    const d = doc();
    edJwk()(d);
    (methods(d)[0].publicKeyJwk as Obj).x = twisted;
    expect(edOutcome(d)).toBe('the publicKeyJwk x is not canonical base64url');
  });

  it('counts only lists for verificationMethod and assertionMethod', () => {
    const d = doc();
    d.verificationMethod = methods(d)[0];
    d.assertionMethod = [{ ...(d.verificationMethod as Obj) }];
    // The embedded copy is the only method that counts.
    expect(edOutcome(d)).toBe(true);
    d.assertionMethod = { ...(d.verificationMethod as Obj) };
    expect(edOutcome(d)).toBe('the verificationMethod is not in the DID document');
  });
});
