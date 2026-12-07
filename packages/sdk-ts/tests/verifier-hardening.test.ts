/**
 * The verifier's rules, attacked one at a time:
 *
 * - no key, no pass (a verdict of valid always means a signature was checked);
 * - every proof is bound to the issuer, for assertionMethod, and did:web keys
 *   come only from the DID document's assertionMethod list;
 * - vouchVersion, the shape of the credential, proof times;
 * - the earlier composite proof, the exact ML-DSA proof type, and the
 *   one-line verify() forwarding every option;
 * - status checked by default, replay with a store;
 * - delegation chains need trusted starting points (call, env, saved file),
 *   have no fixed depth limit but a 1 MiB size guard, and the passport's links
 *   come from the signed grants;
 * - did:web URL rules, strict times and skew, and Agent.load.
 */
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { Agent } from '../src/agent';
import { buildProof, hashData } from '../src/data-integrity';
import { buildDualProof, generateMLDSA44KeyPair } from '../src/data-integrity-hybrid';
import { buildCompositeProof } from './composite-helper';
import { didWebToUrl } from '../src/did-resolve';
import { b58encode, encodeEd25519Public, encodeMLDSA44Public } from '../src/multikey';
import { DEFAULT_REPLAY_STORE_ENTRIES, MemoryReplayStore, ReplayStoreError } from '../src/replay';
import { buildStatusListCredential, buildStatusListEntry, StatusList } from '../src/status-list';
import { ProtocolTimeError } from '../src/timefmt';
import {
  REASON_NO_KEY,
  REASON_UNPINNED_DID_KEY,
  REASON_START_NOT_LISTED,
  REASON_UNTRUSTED_START,
  untrustedRootReason,
  Verifier,
  verify,
  verifyDelegationChain,
} from '../src/verifier';

type Obj = Record<string, unknown>;

/** The issuer of a chained credential's first grant: where its chain starts. */
function chainStart(credential: unknown): string {
  const subject = (credential as { credentialSubject: { delegationChain: { issuer: string }[] } })
    .credentialSubject;
  return subject.delegationChain[0].issuer;
}

const NOW = new Date('2026-06-01T00:02:00Z');
const FROM = '2026-06-01T00:00:00Z';
const UNTIL = '2026-06-01T00:05:00Z';

interface Key {
  priv: crypto.KeyObject;
  pub: crypto.KeyObject;
  raw: Uint8Array;
  multikey: string;
  didKey: string;
  jwk: string;
}

function newKey(): Key {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' }) as { x: string };
  const raw = new Uint8Array(Buffer.from(jwk.x, 'base64url'));
  const multikey = encodeEd25519Public(raw);
  return { priv: privateKey, pub: publicKey, raw, multikey, didKey: `did:key:${multikey}`, jwk: JSON.stringify(jwk) };
}

function unsigned(issuer: string, over: Obj = {}, subjectOver: Obj = {}, intentOver: Obj = {}): Obj {
  return {
    '@context': ['https://www.w3.org/ns/credentials/v2', 'https://vouch-protocol.com/contexts/v1'],
    id: `urn:uuid:${crypto.randomUUID()}`,
    type: ['VerifiableCredential', 'VouchCredential'],
    issuer,
    validFrom: FROM,
    validUntil: UNTIL,
    credentialSubject: {
      id: issuer,
      vouchVersion: '1.0',
      intent: { action: 'read', target: 'inbox', resource: 'https://mail.example.com/inbox', ...intentOver },
      ...subjectOver,
    },
    ...over,
  };
}

function sign(cred: Obj, key: Key, vm: string, proofOver: Obj = {}): Obj {
  const doc: Obj = { ...cred };
  delete doc.proof;
  const proof = buildProof(doc, {
    privateKey: key.priv,
    verificationMethod: vm,
    created: new Date(FROM),
    ...(proofOver as object),
  }) as unknown as Obj;
  return { ...doc, proof: { ...proof } };
}

function signedDidKey(key: Key, over: Obj = {}, subjectOver: Obj = {}, intentOver: Obj = {}): Obj {
  return sign(unsigned(key.didKey, over, subjectOver, intentOver), key, `${key.didKey}#key-1`);
}

/** The fields a signer writes on a delegation link: the scope as written, and the grant's window. */
function linkFields(grant: Obj): Obj {
  return {
    intent: (grant.credentialSubject as Obj).intent,
    validFrom: grant.validFrom,
    validUntil: grant.validUntil,
  };
}

/** The parentProofValue a delegation link carries: the first 64 characters of its grant's proofValue. */
function boundTo(grant: Obj): string {
  return String((grant.proof as Obj).proofValue).slice(0, 64);
}

/** Re-sign after adding extra proof members to the unsigned proof. */
function signWithProofFields(cred: Obj, key: Key, vm: string, fields: Obj): Obj {
  const doc: Obj = { ...cred };
  delete doc.proof;
  const unsignedProof: Obj = {
    type: 'DataIntegrityProof',
    cryptosuite: 'eddsa-jcs-2022',
    created: FROM,
    verificationMethod: vm,
    proofPurpose: 'assertionMethod',
    ...fields,
  };
  const sig = crypto.sign(null, hashData(doc, unsignedProof), key.priv);
  return { ...doc, proof: { ...unsignedProof, proofValue: 'z' + b58encode(new Uint8Array(sig)) } };
}

// These tests check other rules, so the caller vouches for every did:key; the
// did:key pin rule has its own tests ('a did:key is accepted only when pinned').
const offline = { now: NOW, allowDidResolution: false, requirePinnedDidKey: false };
const unpinned = { now: NOW, allowDidResolution: false };

// ---------------------------------------------------------------------------

describe('no key, no pass', () => {
  it('a credential nobody signed never verifies without a key', async () => {
    const forged = unsigned('did:web:nobody.invalid');
    forged.proof = {
      type: 'DataIntegrityProof',
      cryptosuite: 'eddsa-jcs-2022',
      created: FROM,
      verificationMethod: 'did:web:nobody.invalid#key-1',
      proofPurpose: 'assertionMethod',
      proofValue: 'zThisIsNotASignature',
    };
    expect((await Verifier.verify(forged, undefined, 30, offline)).error).toBe(REASON_NO_KEY);
    const viaFetch = await Verifier.verify(forged, undefined, 30, {
      now: NOW,
      fetchDidDocument: async () => {
        throw new Error('offline');
      },
    });
    expect(viaFetch.isValid).toBe(false);
    expect(viaFetch.error).toBe(REASON_NO_KEY);
    expect((await verify(forged, undefined, offline)).isValid).toBe(false);
    expect((await new Verifier().checkVouchCredential(forged, offline)).error).toBe(REASON_NO_KEY);
  });

  it('a did:key is accepted only when pinned or listed', async () => {
    const k = newKey();
    const did = k.didKey;
    const fresh = () => signedDidKey(k);
    const refused = await Verifier.verify(fresh(), undefined, 30, unpinned);
    expect(refused.isValid).toBe(false);
    expect(refused.error).toBe(REASON_UNPINNED_DID_KEY);
    expect((await verify(fresh(), undefined, unpinned)).error).toBe(REASON_UNPINNED_DID_KEY);
    expect((await new Verifier().checkVouchCredential(fresh(), unpinned)).error).toBe(REASON_UNPINNED_DID_KEY);
    // Pinned: its key handed over, a resolver that names it, or the instance's trusted keys.
    expect((await Verifier.verify(fresh(), k.multikey, 30, unpinned)).isValid).toBe(true);
    expect((await Verifier.verify(fresh(), undefined, 30, { ...unpinned, keyResolver: (d: string) => (d === did ? k.multikey : null) })).isValid).toBe(true);
    expect((await new Verifier({ trustedRoots: { [did]: k.jwk } }).checkVouchCredential(fresh(), unpinned)).isValid).toBe(true);
    // Listed: named as a trusted root.
    expect((await Verifier.verify(fresh(), undefined, 30, { ...unpinned, trustedRoots: [did] })).isValid).toBe(true);
    // A resolver that names someone else, or another root, does not pin it.
    expect((await Verifier.verify(fresh(), undefined, 30, { ...unpinned, keyResolver: () => null })).isValid).toBe(false);
    const other = newKey();
    expect((await Verifier.verify(fresh(), undefined, 30, { ...unpinned, trustedRoots: [other.didKey] })).isValid).toBe(false);
    // A forged or tampered credential still gets its own reason first.
    const bad = fresh() as { credentialSubject: { intent: { resource: string } } };
    bad.credentialSubject.intent.resource = 'https://evil.example.com';
    expect((await Verifier.verify(bad, undefined, 30, unpinned)).error).toBe('the signature does not verify');
  });

  it('a genuine did:key credential verifies with no key, a tampered one does not', async () => {
    const k = newKey();
    const good = signedDidKey(k);
    expect((await Verifier.verify(good, undefined, 30, offline)).isValid).toBe(true);
    const bad = JSON.parse(JSON.stringify(good));
    bad.credentialSubject.intent.resource = 'https://evil.example.com';
    const r = await Verifier.verify(bad, undefined, 30, offline);
    expect(r.isValid).toBe(false);
    expect(r.error).toBe('the signature does not verify');
  });

  it('checkStructureOnly is the only keyless shape check, and returns no passport', () => {
    const forged = signedDidKey(newKey());
    (forged.proof as Obj).proofValue = 'zNope';
    const r = Verifier.checkStructureOnly(forged, { now: NOW });
    expect(r.isValid).toBe(true);
    expect(r.passport).toBeNull();
  });
});

describe('did:web keys come from the DID document', () => {
  const k = newKey();
  const did = 'did:web:issuer.example';
  const vm = `${did}#key-1`;
  const cred = sign(unsigned(did), k, vm);
  const method = { id: vm, type: 'Multikey', controller: did, publicKeyMultibase: k.multikey };
  // One credential checked against many documents: replay store off.
  const run = (doc: unknown, c: Obj = cred) =>
    Verifier.verify(c, undefined, 30, { now: NOW, fetchDidDocument: async () => doc, replayStore: false });

  it('uses the assertionMethod key the proof names', async () => {
    let asked = '';
    const r = await Verifier.verify(cred, undefined, 30, {
      now: NOW,
      fetchDidDocument: async (url) => {
        asked = url;
        return { id: did, verificationMethod: [method], assertionMethod: [vm] };
      },
    });
    expect(r.isValid).toBe(true);
    expect(asked).toBe('https://issuer.example/.well-known/did.json');
  });

  it('accepts relative ids and embedded methods', async () => {
    expect((await run({ id: did, verificationMethod: [{ ...method, id: '#key-1' }], assertionMethod: ['#key-1'] })).isValid).toBe(true);
    expect((await run({ id: did, assertionMethod: [method] })).isValid).toBe(true);
  });

  it('refuses a key that is not in assertionMethod, another controller, a wrong id or duplicate ids', async () => {
    for (const doc of [
      { id: did, verificationMethod: [method], authentication: [vm] },
      { id: did, verificationMethod: [{ ...method, controller: 'did:web:other.example' }], assertionMethod: [vm] },
      { id: 'did:web:other.example', verificationMethod: [method], assertionMethod: [vm] },
      { id: did, verificationMethod: [method, method], assertionMethod: [vm] },
      { id: did, verificationMethod: [{ ...method, id: `${did}#key-9` }], assertionMethod: [`${did}#key-9`] },
    ]) {
      expect((await run(doc)).error).toBe(REASON_NO_KEY);
    }
  });

  it('a JWK must be usable for verifying', async () => {
    const jwk = JSON.parse(k.jwk);
    const asJwk = (j: Obj) => ({
      id: did,
      verificationMethod: [{ id: vm, type: 'JsonWebKey', controller: did, publicKeyJwk: j }],
      assertionMethod: [vm],
    });
    expect((await run(asJwk(jwk))).isValid).toBe(true);
    expect((await run(asJwk({ ...jwk, use: 'enc' }))).error).toBe(REASON_NO_KEY);
    expect((await run(asJwk({ ...jwk, key_ops: ['encrypt'] }))).error).toBe(REASON_NO_KEY);
  });

  it('when the document publishes an ML-DSA-44 key, a single classical proof is refused', async () => {
    const ml = generateMLDSA44KeyPair();
    const doc = {
      id: did,
      verificationMethod: [
        method,
        { id: `${did}#key-2`, type: 'Multikey', controller: did, publicKeyMultibase: encodeMLDSA44Public(ml.publicKey) },
      ],
      assertionMethod: [vm, `${did}#key-2`],
    };
    expect((await run(doc)).error).toBe('a post-quantum proof is required');
    const base = unsigned(did);
    const set = { ...base, proof: buildDualProof(base, {
      ed25519PrivateKey: k.priv,
      mldsa44SecretKey: ml.secretKey,
      ed25519VerificationMethod: vm,
      created: new Date(FROM),
    }) };
    expect((await run(doc, set)).isValid).toBe(true);
  });
});

describe('proof binding and credential shape', () => {
  const k = newKey();
  const other = newKey();

  it('every proof must be the issuer\'s, for assertionMethod', async () => {
    const auth = sign(unsigned(k.didKey), k, `${k.didKey}#key-1`, { proofPurpose: 'authentication' });
    expect((await Verifier.verify(auth, k.multikey, 30, offline)).error).toBe("a proof's purpose is not assertionMethod");
    const foreign = sign(unsigned(k.didKey), k, `${other.didKey}#key-1`);
    expect((await Verifier.verify(foreign, k.multikey, 30, offline)).error).toBe(
      "a proof's verificationMethod does not belong to the issuer"
    );
  });

  it('accepts an issuer object (VC 2.0) and refuses a number', async () => {
    const asObject = sign(unsigned(k.didKey, { issuer: { id: k.didKey, name: 'x' } }), k, `${k.didKey}#key-1`);
    expect((await Verifier.verify(asObject, undefined, 30, offline)).isValid).toBe(true);
    const asNumber = sign(unsigned(k.didKey, { issuer: 7 }), k, `${k.didKey}#key-1`);
    expect((await Verifier.verify(asNumber, k.multikey, 30, offline)).error).toBe("the credential's issuer is not a DID");
  });

  it('refuses a missing or unsupported vouchVersion', async () => {
    for (const v of [undefined, '99', 1, null]) {
      const c = signedDidKey(k, {}, { vouchVersion: v });
      expect((await Verifier.verify(c, undefined, 30, offline)).error).toBe(
        'credentialSubject.vouchVersion is missing or not supported'
      );
    }
  });

  it('intent.resource is a non-empty string, a relative name included', async () => {
    expect((await Verifier.verify(signedDidKey(k, {}, {}, { resource: 'reports/q3.txt' }), undefined, 30, offline)).isValid).toBe(true);
    for (const res of ['', 7, { a: 1 }, true]) {
      const r = await Verifier.verify(signedDidKey(k, {}, {}, { resource: res }), undefined, 30, offline);
      expect(r.error).toBe('intent.resource is missing or is not a non-empty string');
    }
    const r = await Verifier.verify(signedDidKey(k), undefined, 30, { ...offline, expectedResource: 'https://other/' });
    expect(r.error).toBe('intent.resource is not the expected resource');
  });

  it('checks the @context and type', async () => {
    const noCtx = signedDidKey(k, { '@context': ['https://example.com/other'] });
    expect((await Verifier.verify(noCtx, undefined, 30, offline)).isValid).toBe(false);
    const noType = signedDidKey(k, { type: ['VerifiableCredential'] });
    expect((await Verifier.verify(noType, undefined, 30, offline)).isValid).toBe(false);
  });

  it('refuses an expired proof and a malformed created', async () => {
    const vm = `${k.didKey}#key-1`;
    const expired = signWithProofFields(unsigned(k.didKey), k, vm, { expires: '2026-06-01T00:00:30Z' });
    expect((await Verifier.verify(expired, undefined, 30, offline)).error).toBe('a proof expired');
    // created must be a valid time but is not compared to the clock.
    const future = signWithProofFields(unsigned(k.didKey), k, vm, { created: '2026-06-01T00:04:00Z' });
    expect((await Verifier.verify(future, undefined, 30, offline)).isValid).toBe(true);
    const badCreated = signWithProofFields(unsigned(k.didKey), k, vm, { created: '2026-06-01 00:04:00' });
    expect((await Verifier.verify(badCreated, undefined, 30, offline)).error).toBe("a proof's created is not a valid time");
    const bad = signWithProofFields(unsigned(k.didKey), k, vm, { expires: 'tomorrow' });
    expect((await Verifier.verify(bad, undefined, 30, offline)).error).toBe("a proof's expires is not a valid time");
  });

  it('refuses a missing or null bound, which would read as an open window', async () => {
    for (const over of [{ validUntil: null }, { validFrom: null }, { validUntil: undefined }]) {
      const c = signedDidKey(k, over);
      expect((await Verifier.verify(c, undefined, 30, offline)).error).toBe('the credential has no validity window');
    }
  });

  it('refuses an inverted window and loose time spellings', async () => {
    const inverted = signedDidKey(k, { validFrom: UNTIL, validUntil: FROM });
    expect((await Verifier.verify(inverted, undefined, 30, offline)).error).toBe(
      "the credential's validity window ends before it starts"
    );
    for (const until of ['2026-06-01T00:05:00', '2026-06-01 00:05:00Z', '2026-06-01t00:05:00z', 'June 1, 2026']) {
      const c = signedDidKey(k, { validUntil: until });
      expect((await Verifier.verify(c, undefined, 30, offline)).error).toBe(
        "the credential's validity window is not valid times"
      );
    }
  });

  it('refuses a bad skew or now as a caller error', async () => {
    const c = signedDidKey(k);
    await expect(Verifier.verify(c, undefined, 121, offline)).rejects.toThrow(ProtocolTimeError);
    await expect(Verifier.verify(c, undefined, -1, offline)).rejects.toThrow(ProtocolTimeError);
    await expect(Verifier.verify(c, undefined, 30, { now: '2026-06-01T00:02:00' })).rejects.toThrow(ProtocolTimeError);
    expect(() => new Verifier({ clockSkewSeconds: 3600 })).toThrow(ProtocolTimeError);
  });

  it('never throws on hostile input', async () => {
    const deep = '['.repeat(100_000) + ']'.repeat(100_000);
    expect((await Verifier.verify(deep, k.multikey, 30, offline)).isValid).toBe(false);
    for (const junk of [null, 7, 'x', [], { proof: [] }, { credentialSubject: 'x' }]) {
      expect((await Verifier.verify(junk as never, k.multikey, 30, offline)).isValid).toBe(false);
    }
  });
});

describe('post-quantum shapes and the one-line verify', () => {
  const k = newKey();
  const ml = generateMLDSA44KeyPair();
  const vm = `${k.didKey}#key-1`;
  const base = unsigned(k.didKey);
  const set = { ...base, proof: buildDualProof(base, {
    ed25519PrivateKey: k.priv,
    mldsa44SecretKey: ml.secretKey,
    ed25519VerificationMethod: vm,
    created: new Date(FROM),
  }) };

  it('a valid composite credential is refused, even with the ML-DSA-44 key', async () => {
    // 4.0: one proof object is an eddsa-jcs-2022 proof or it is refused. The
    // composite proof here carries two valid signatures.
    const composite = { ...base, proof: buildCompositeProof(base, {
      ed25519PrivateKey: k.priv,
      mldsa44SecretKey: ml.secretKey,
      verificationMethod: vm,
      created: new Date(FROM),
    }) };
    const withMl = await Verifier.verify(composite, k.multikey, 30, { ...offline, mldsa44PublicKey: ml.publicKey });
    expect(withMl.isValid).toBe(false);
    expect(withMl.error).toBe('a proof uses an unsupported cryptosuite');
    const withoutMl = await Verifier.verify(composite, k.multikey, 30, offline);
    expect(withoutMl.isValid).toBe(false);
    expect(withoutMl.error).toBe('a proof uses an unsupported cryptosuite');
  });

  it('checks the ML-DSA proof type exactly', async () => {
    const bad = JSON.parse(JSON.stringify(set));
    bad.proof[1].type = 'BogusProof';
    expect((await Verifier.verify(bad, k.multikey, 30, { ...offline, mldsa44PublicKey: ml.publicKey })).isValid).toBe(false);
  });

  it('refuses a set with an extra member', async () => {
    const extra = JSON.parse(JSON.stringify(set));
    extra.proof.push({ ...extra.proof[0] });
    expect((await Verifier.verify(extra, k.multikey, 30, { ...offline, mldsa44PublicKey: ml.publicKey })).error).toBe(
      'a proof set must be one eddsa-jcs-2022 proof and one proof of each post-quantum suite it carries'
    );
  });

  it('verify() forwards mldsa44PublicKey: a set stripped to its classical proof is refused', async () => {
    const o = { ...offline, replayStore: false as const };
    expect((await verify(set, k.multikey, { ...o, mldsa44PublicKey: ml.publicKey })).isValid).toBe(true);
    const stripped = { ...base, proof: (set.proof as unknown[])[0] };
    expect((await verify(stripped, k.multikey, o)).isValid).toBe(true);
    const r = await verify(stripped, k.multikey, { ...o, mldsa44PublicKey: ml.publicKey });
    expect(r.isValid).toBe(false);
    expect(r.error).toBe('a post-quantum proof is required');
  });
});

describe('replay store', () => {
  const k = newKey();

  it('is on by default: verify() accepts a credential once', async () => {
    const c = signedDidKey(k);
    expect((await verify(c, undefined, offline)).isValid).toBe(true);
    const again = await verify(c, undefined, offline);
    expect(again.error).toBe('this credential was already used');
    // The static Verifier.verify shares the same default store.
    expect((await Verifier.verify(c, undefined, 30, offline)).error).toBe('this credential was already used');
    // A different credential from the same issuer is fine.
    expect((await verify(signedDidKey(k), undefined, offline)).isValid).toBe(true);
    // Turned off explicitly, there is no replay tracking.
    expect((await verify(c, undefined, { ...offline, replayStore: false })).isValid).toBe(true);
  });

  it('each Verifier instance keeps its own store', async () => {
    const c = signedDidKey(k);
    const a = new Verifier();
    const b = new Verifier();
    expect((await a.checkVouchCredential(c, offline)).isValid).toBe(true);
    expect((await a.checkVouchCredential(c, offline)).error).toBe('this credential was already used');
    expect((await b.checkVouchCredential(c, offline)).isValid).toBe(true);
  });

  it('a shared store given by the caller is used instead', async () => {
    const store = new MemoryReplayStore();
    const c = signedDidKey(k);
    expect((await verify(c, undefined, { ...offline, replayStore: store })).isValid).toBe(true);
    expect((await new Verifier().checkVouchCredential(c, { ...offline, replayStore: store })).error).toBe(
      'this credential was already used'
    );
  });

  it('single use is for credentials valid 12 hours or less; longer ones are shown many times', async () => {
    const long = signedDidKey(k, { validUntil: '2026-06-01T12:00:01Z' });
    expect((await verify(long, undefined, offline)).isValid).toBe(true);
    expect((await verify(long, undefined, offline)).isValid).toBe(true); // not tracked
    const twelve = signedDidKey(k, { validUntil: '2026-06-01T12:00:00Z' });
    expect((await verify(twelve, undefined, offline)).isValid).toBe(true);
    expect((await verify(twelve, undefined, offline)).error).toBe('this credential was already used');
    // A wider window makes a 24-hour credential single use too.
    const day = signedDidKey(k, { validUntil: '2026-06-02T00:00:00Z' });
    const wide = { ...offline, maxReplayWindowSeconds: 86400 };
    expect((await verify(day, undefined, wide)).isValid).toBe(true);
    expect((await verify(day, undefined, wide)).error).toBe('this credential was already used');
  });

  it('forgets a credential once it has expired', async () => {
    let clock = NOW.getTime();
    const store = new MemoryReplayStore({ now: () => clock });
    const c = signedDidKey(k);
    expect((await Verifier.verify(c, undefined, 30, { ...offline, replayStore: store })).isValid).toBe(true);
    clock = Date.parse('2026-06-01T00:05:31Z');
    expect(store.checkAndMark('0'.repeat(64), clock + 1)).toBe(true);
    expect(store.size).toBe(2);
  });

  it('refuses when the store cannot answer', async () => {
    const broken = { checkAndMark: () => { throw new Error('down'); } };
    const r = await Verifier.verify(signedDidKey(k), undefined, 30, { ...offline, replayStore: broken });
    expect(r.error).toBe('the replay store could not answer');
  });

  it('the default store holds a million live entries', () => {
    expect(DEFAULT_REPLAY_STORE_ENTRIES).toBe(1_000_000);
  });

  it('purges in expiry order and keeps a key marked again', () => {
    let now = 0;
    const store = new MemoryReplayStore({ maxEntries: 3, now: () => now });
    const key = (n: number) => crypto.createHash('sha256').update(String(n)).digest('hex');
    expect(store.checkAndMark(key(1), 30)).toBe(true);
    expect(store.checkAndMark(key(2), 10)).toBe(true);
    expect(store.checkAndMark(key(3), 20)).toBe(true);
    now = 15; // only key(2) has expired
    expect(store.checkAndMark(key(4), 100)).toBe(true);
    expect(store.checkAndMark(key(1), 100)).toBe(false);
    expect(store.checkAndMark(key(3), 100)).toBe(false);
    expect(() => store.checkAndMark(key(5), 100)).toThrow(ReplayStoreError);
  });

  it('a full store purges expired entries, then refuses rather than forget a live one', () => {
    let now = 0;
    const store = new MemoryReplayStore({ maxEntries: 2, now: () => now });
    const key = (n: number) => crypto.createHash('sha256').update(String(n)).digest('hex');
    expect(store.checkAndMark(key(1), 10)).toBe(true);
    expect(store.checkAndMark(key(2), 100)).toBe(true);
    expect(() => store.checkAndMark(key(3), 100)).toThrow(ReplayStoreError);
    now = 50;
    expect(store.checkAndMark(key(3), 100)).toBe(true);
    expect(store.checkAndMark(key(2), 100)).toBe(false);
  });
});

describe('status is checked by default', () => {
  const k = newKey();
  const url = 'https://issuer.example/status/1';
  const list = new StatusList({ statusListId: url });
  list.revoke(7);
  const listCred = buildStatusListCredential({
    issuerDid: k.didKey,
    statusList: list,
    validFrom: new Date('2026-05-15T00:00:00Z'),
    validSeconds: 60 * 24 * 3600,
  }) as unknown as Obj;
  const signedList = { ...listCred, proof: buildProof(listCred, { privateKey: k.priv, verificationMethod: `${k.didKey}#key-1`, created: new Date('2026-05-15T00:00:00Z') }) };
  const withStatus = (index: number) =>
    signedDidKey(k, { credentialStatus: buildStatusListEntry({ statusListCredential: url, statusListIndex: index }) });
  const fetchStatusList = async (u: string) => {
    if (u !== url) throw new Error('not found');
    return JSON.parse(JSON.stringify(signedList));
  };

  it('a clear bit passes and a set bit is refused', async () => {
    expect((await Verifier.verify(withStatus(5), undefined, 30, { ...offline, fetchStatusList })).isValid).toBe(true);
    expect((await Verifier.verify(withStatus(7), undefined, 30, { ...offline, fetchStatusList })).error).toBe('revoked');
  });

  it('a list that cannot be fetched or checked fails closed', async () => {
    const down = async () => {
      throw new Error('500 <html>internals</html>');
    };
    const r = await Verifier.verify(withStatus(5), undefined, 30, { ...offline, fetchStatusList: down });
    expect(r.error).toBe('status_unavailable');
    const tampered = async () => {
      const l = JSON.parse(JSON.stringify(signedList));
      l.validUntil = '2099-01-01T00:00:00Z';
      return l;
    };
    expect((await Verifier.verify(withStatus(5), undefined, 30, { ...offline, fetchStatusList: tampered })).error).toBe(
      'status_unavailable'
    );
  });

  it('checkStatus: false turns it off, plainly', async () => {
    expect((await Verifier.verify(withStatus(7), undefined, 30, { ...offline, checkStatus: false })).isValid).toBe(true);
  });
});

describe('delegation chains: trusted starting points, budget and passport', () => {
  const VECTOR = path.join(__dirname, '..', '..', '..', 'test-vectors', 'delegation-chain', 'vector.json');
  const cases = JSON.parse(fs.readFileSync(VECTOR, 'utf8')).cases as Array<{
    name: string;
    now: string;
    credential: Obj;
    trustedRoots: string[];
  }>;
  const valid = cases.find((c) => c.name === 'valid_two_hop')!;
  const six = cases.find((c) => c.name === 'long_valid_chain_six_links')!;
  // These checks show the same vector credential again and again, so the
  // replay store (on by default) is off.
  const opts = (c: { now: string }) => ({ now: new Date(c.now), allowDidResolution: false, replayStore: false as const });
  let savedHome: string | undefined;
  let savedEnv: string | undefined;
  let home: string;

  beforeEach(() => {
    savedHome = process.env.HOME;
    savedEnv = process.env.VOUCH_TRUSTED_ROOTS;
    delete process.env.VOUCH_TRUSTED_ROOTS;
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-roots-'));
    process.env.HOME = home;
  });
  afterEach(() => {
    if (savedHome === undefined) delete process.env.HOME;
    else process.env.HOME = savedHome;
    if (savedEnv === undefined) delete process.env.VOUCH_TRUSTED_ROOTS;
    else process.env.VOUCH_TRUSTED_ROOTS = savedEnv;
    fs.rmSync(home, { recursive: true, force: true });
  });

  it('a chained credential with no trusted roots anywhere is refused, plainly', async () => {
    const r = await Verifier.verify(valid.credential, undefined, 30, opts(valid));
    // The refusal names the chain's own starting point and the command that trusts it.
    const start = chainStart(valid.credential);
    expect(start.startsWith('did:')).toBe(true);
    expect(r.error).toBe(untrustedRootReason(start, false));
    expect(r.error).toBe(`the chain's starting point is not trusted: run \`vouch trust ${start}\``);
    expect(await verifyDelegationChain(valid.credential, opts(valid))).toBe('untrusted_principal');
  });

  it('roots come only from the call: never the environment or a saved file', async () => {
    const root = valid.trustedRoots[0];
    expect((await verify(valid.credential, undefined, { ...opts(valid), trustedRoots: [root] })).isValid).toBe(true);
    process.env.VOUCH_TRUSTED_ROOTS = `did:web:someone.example,${root}`;
    fs.mkdirSync(path.join(home, '.vouch'));
    fs.writeFileSync(path.join(home, '.vouch', 'trusted_roots'), `# mine\n${root}\n`, { mode: 0o600 });
    expect((await verify(valid.credential, undefined, opts(valid))).error).toBe(
      untrustedRootReason(chainStart(valid.credential), false)
    );
  });

  it('a chain that starts elsewhere is refused; a bare domain means its did:web', async () => {
    const r = await verify(valid.credential, undefined, { ...opts(valid), trustedRoots: ['yourcompany.com'] });
    expect(r.error).toBe(untrustedRootReason(chainStart(valid.credential), true));
    expect(r.error).toBe(
      `the chain's starting point is not trusted: run \`vouch trust ${chainStart(valid.credential)}\` ` +
        '(it is not one of the trusted roots)'
    );
    expect(
      await verifyDelegationChain(valid.credential, { ...opts(valid), trustedRoots: ['did:web:yourcompany.com'] })
    ).toBe('untrusted_principal');
  });

  it('has no fixed depth limit; a caller limit still applies', async () => {
    const roots = six.trustedRoots;
    expect((await verify(six.credential, undefined, { ...opts(six), trustedRoots: roots })).isValid).toBe(true);
    const capped = await verify(six.credential, undefined, { ...opts(six), trustedRoots: roots, maxDepth: 3 });
    expect(capped.error).toBe('verifier_budget_exceeded');
  });

  it('refuses a chain over 1 MiB before checking signatures', async () => {
    const big = JSON.parse(JSON.stringify(valid.credential));
    big.credentialSubject.delegationChain[0].note = 'a'.repeat(1_100_000);
    const r = await verify(big, undefined, { ...opts(valid), trustedRoots: valid.trustedRoots });
    expect(r.error).toBe('verifier_budget_exceeded');
    expect(await verifyDelegationChain(big, { ...opts(valid), trustedRoots: valid.trustedRoots })).toBe(
      'verifier_budget_exceeded'
    );
  });

  it('a delegationChain that is not a list is refused', async () => {
    for (const chain of [{ a: 1 }, 'x', 7]) {
      const c = JSON.parse(JSON.stringify(valid.credential));
      c.credentialSubject.delegationChain = chain;
      expect((await verify(c, undefined, { ...opts(valid), trustedRoots: valid.trustedRoots })).isValid).toBe(false);
    }
  });

  it("the passport's links come from the signed grants, never the links' own fields", async () => {
    // The leaf signs its own chain, so it can write anything into a link's
    // fields; only the embedded grant is signed by the root.
    const root = newKey();
    const leafKey = newKey();
    const grant = sign(
      unsigned(root.didKey, {}, {}, { resource: 'https://mail.example.com', delegatee: leafKey.didKey }),
      root,
      `${root.didKey}#key-1`
    );
    const link = {
      issuer: root.didKey,
      subject: leafKey.didKey,
      intent: { action: 'everything', target: '*', resource: 'https://evil.example/' },
      validFrom: FROM,
      validUntil: '2099-01-01T00:00:00Z',
      parentProofValue: boundTo(grant),
      parentCredential: grant,
    };
    const leaf = sign(unsigned(leafKey.didKey, {}, { delegationChain: [link] }), leafKey, `${leafKey.didKey}#key-1`);
    const r = await verify(leaf, undefined, { now: NOW, allowDidResolution: false, trustedRoots: [root.didKey] });
    expect(r.isValid).toBe(true);
    const got = r.passport!.delegationChain[0];
    expect(got.intent).toEqual((grant.credentialSubject as Obj).intent);
    expect(got.validUntil).toBe(UNTIL);
    expect(got.subject).toBe(leafKey.didKey);
    expect(got.issuer).toBe(root.didKey);
  });
});

describe('a delegation grant with credentialStatus is checked too', () => {
  it('a revoked grant takes the leaf down; checkStatus: false turns it off', async () => {
    const root = newKey();
    const leafKey = newKey();
    const url = 'https://root.example/status/1';
    const list = new StatusList({ statusListId: url });
    list.revoke(3);
    const lc = buildStatusListCredential({
      issuerDid: root.didKey,
      statusList: list,
      validFrom: new Date('2026-05-15T00:00:00Z'),
      validSeconds: 60 * 24 * 3600,
    }) as unknown as Obj;
    const signedList = { ...lc, proof: buildProof(lc, { privateKey: root.priv, verificationMethod: `${root.didKey}#key-1`, created: new Date('2026-05-15T00:00:00Z') }) };
    const fetchStatusList = async () => JSON.parse(JSON.stringify(signedList));
    const leafFor = (index: number) => {
      const grant = sign(
        unsigned(
          root.didKey,
          { credentialStatus: buildStatusListEntry({ statusListCredential: url, statusListIndex: index }) },
          {},
          { resource: 'https://mail.example.com', delegatee: leafKey.didKey }
        ),
        root,
        `${root.didKey}#key-1`
      );
      const link = { issuer: root.didKey, subject: leafKey.didKey, ...linkFields(grant), parentProofValue: boundTo(grant), parentCredential: grant };
      return sign(unsigned(leafKey.didKey, {}, { delegationChain: [link] }), leafKey, `${leafKey.didKey}#key-1`);
    };
    const o = { now: NOW, allowDidResolution: false, trustedRoots: [root.didKey], fetchStatusList };
    expect((await verify(leafFor(2), undefined, o)).isValid).toBe(true);
    expect((await verify(leafFor(3), undefined, o)).error).toBe('delegation_revoked');
    expect((await verify(leafFor(3), undefined, { ...o, checkStatus: false })).isValid).toBe(true);
  });
});

describe('did:web URLs', () => {
  it('builds the URL the DID names', () => {
    expect(didWebToUrl('did:web:example.com')).toBe('https://example.com/.well-known/did.json');
    expect(didWebToUrl('did:web:example.com:user:alice')).toBe('https://example.com/user/alice/did.json');
    expect(didWebToUrl('did:web:example.com%3A8443')).toBe('https://example.com:8443/.well-known/did.json');
  });

  it('refuses everything else', () => {
    for (const did of [
      'did:web:user@example.com',
      'did:web:127.0.0.1',
      'did:web:127.1',
      'did:web:0x7f000001',
      'did:web:example.com%3A0',
      'did:web:example.com%3A65536',
      'did:web:example.com%3A08443',
      'did:web:example%2Ecom',
      'did:web:example.com:..',
      'did:web:example.com:%2e%2e',
      'did:web:example.com:a%2Fb',
      'did:web:example.com:a%5Cb',
      'did:web:example.com::x',
      'did:web:example.com:a%20b',
      'did:web:example.com:a%zz',
      'did:web:-bad.example',
      'did:web:',
      'did:web:example.com#frag',
    ]) {
      expect(() => didWebToUrl(did), did).toThrow();
    }
  });
});

describe('Agent.load checks the DID and key belong together', () => {
  it('refuses a did:key of another key and a public key of another private key', () => {
    const a = crypto.generateKeyPairSync('ed25519');
    const b = newKey();
    const aJwk = JSON.stringify(a.privateKey.export({ format: 'jwk' }));
    const aPub = a.publicKey.export({ format: 'jwk' }) as { x: string };
    const aDid = `did:key:${encodeEd25519Public(new Uint8Array(Buffer.from(aPub.x, 'base64url')))}`;
    expect(Agent.load(aJwk, aDid).did).toBe(aDid);
    expect(() => Agent.load(aJwk, b.didKey)).toThrow(/does not name this private key/);
    expect(() => Agent.load(aJwk, aDid, { publicKeyJwk: b.jwk })).toThrow(/does not belong/);
    expect(() => Agent.load(aJwk, 'not-a-did')).toThrow();
    expect(Agent.load(aJwk, 'did:web:agent.example').did).toBe('did:web:agent.example');
  });
});

describe('the untrusted-root refusal names a plain DID only', () => {
  it('names the chain start, and nothing else a credential states', () => {
    const did = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
    expect(untrustedRootReason(did, false)).toBe(
      `the chain's starting point is not trusted: run \`vouch trust ${did}\``
    );
    expect(untrustedRootReason('did:web:example.org%3A8443:team', true)).toBe(
      "the chain's starting point is not trusted: run `vouch trust did:web:example.org%3A8443:team` " +
        '(it is not one of the trusted roots)'
    );
    for (const odd of [undefined, null, '', 'did:web:a\nrun rm -rf', 'did:web:' + 'a'.repeat(300), 'not-a-did', 7]) {
      expect(untrustedRootReason(odd, false)).toBe(REASON_UNTRUSTED_START);
      expect(untrustedRootReason(odd, true)).toBe(REASON_START_NOT_LISTED);
    }
  });
});

describe('a delegation chain is checked from its root before the issuer is resolved', () => {
  const leafDid = 'did:web:agent.example';
  const leafVm = `${leafDid}#key-1`;

  /** A did:web leaf under a one-link chain from `root`; `signer` signs the grant. */
  function chained(root: Key, signer: Key, leafKey: Key): Obj {
    const grant = sign(
      unsigned(root.didKey, {}, {}, { resource: 'https://mail.example.com', delegatee: leafDid }),
      signer,
      `${root.didKey}#key-1`
    );
    const link = { issuer: root.didKey, subject: leafDid, ...linkFields(grant), parentProofValue: boundTo(grant), parentCredential: grant };
    return sign(unsigned(leafDid, {}, { delegationChain: [link] }), leafKey, leafVm);
  }

  /** Serves the leaf's DID document and records every DID document asked for. */
  function server(leafKey: Key) {
    const fetched: string[] = [];
    const resolved: string[] = [];
    const doc = {
      id: leafDid,
      verificationMethod: [{ id: leafVm, type: 'Multikey', controller: leafDid, publicKeyMultibase: leafKey.multikey }],
      assertionMethod: [leafVm],
    };
    return {
      fetched,
      resolved,
      fetchDidDocument: async (url: string) => {
        fetched.push(url);
        return doc;
      },
      keyResolver: (did: string) => {
        resolved.push(did);
        return null;
      },
    };
  }

  it('fetches nothing for a did:web issuer whose root grant does not verify, and gives the chain reason', async () => {
    const root = newKey();
    const forger = newKey();
    const leafKey = newKey();
    const forged = chained(root, forger, leafKey);
    const s = server(leafKey);
    const options = {
      now: NOW,
      trustedRoots: [root.didKey],
      fetchDidDocument: s.fetchDidDocument,
      keyResolver: s.keyResolver,
      replayStore: false as const,
    };
    const r = await Verifier.verify(forged, undefined, 30, options);
    expect(r.isValid).toBe(false);
    expect(r.error).toBe('delegation_signature_invalid');
    expect((await verify(forged, undefined, options)).error).toBe('delegation_signature_invalid');
    expect((await new Verifier().checkVouchCredential(forged, options)).error).toBe('delegation_signature_invalid');
    expect(s.fetched).toEqual([]);
    // Only the trusted root was looked up; the issuer it never signed for was not.
    expect(new Set(s.resolved)).toEqual(new Set([root.didKey]));
  });

  it('resolves the did:web issuer once its root grant has verified', async () => {
    const root = newKey();
    const leafKey = newKey();
    const genuine = chained(root, root, leafKey);
    const s = server(leafKey);
    const r = await Verifier.verify(genuine, undefined, 30, {
      now: NOW,
      trustedRoots: [root.didKey],
      fetchDidDocument: s.fetchDidDocument,
      keyResolver: s.keyResolver,
      replayStore: false,
    });
    expect(r.isValid).toBe(true);
    expect(s.resolved).toEqual([root.didKey, leafDid]);
    expect(s.fetched).toEqual(['https://agent.example/.well-known/did.json']);
  });

  it('a broken chain and a broken issuer proof give the chain reason', async () => {
    const VECTOR = path.join(__dirname, '..', '..', '..', 'test-vectors', 'delegation-chain', 'vector.json');
    const cases = JSON.parse(fs.readFileSync(VECTOR, 'utf8')).cases as Array<{
      name: string;
      now: string;
      credential: Obj;
      trustedRoots: string[];
    }>;
    const base = cases.find((c) => c.name === 'forged_grant_signature')!;
    const both = JSON.parse(JSON.stringify(base.credential)) as Obj;
    both.id = 'urn:uuid:00000000-0000-4000-8000-0000000000ff';
    const issuer = both.issuer as string;
    const options = { now: new Date(base.now), trustedRoots: base.trustedRoots, replayStore: false as const };
    // With the issuer's key handed over, and with the key read from its did:key.
    expect((await Verifier.verify(both, issuer.slice('did:key:'.length), 30, options)).error).toBe(
      'delegation_signature_invalid'
    );
    expect((await Verifier.verify(both, undefined, 30, options)).error).toBe('delegation_signature_invalid');
    // The issuer proof alone is broken: the issuer's reason.
    const fixedChain = JSON.parse(JSON.stringify(cases.find((c) => c.name === 'valid_two_hop')!.credential)) as Obj;
    fixedChain.id = 'urn:uuid:00000000-0000-4000-8000-0000000000fe';
    expect((await Verifier.verify(fixedChain, undefined, 30, options)).error).toBe('the signature does not verify');
  });

  it('a broken chain under an issuer with no key gives the chain reason', async () => {
    const root = newKey();
    const forger = newKey();
    const leafKey = newKey();
    const forged = chained(root, forger, leafKey);
    const r = await Verifier.verify(forged, undefined, 30, {
      now: NOW,
      trustedRoots: [root.didKey],
      fetchDidDocument: async () => {
        throw new Error('offline');
      },
      replayStore: false,
    });
    expect(r.error).toBe('delegation_signature_invalid');
  });
});
