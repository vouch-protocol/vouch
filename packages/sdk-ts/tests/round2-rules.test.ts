/**
 * Round 2 verifier rules, each attacked directly:
 *
 * - D29 null is never "absent" (proof expires, delegationChain, parentProofValue,
 *   status list bounds).
 * - D30 a chain is checked for continuity and a trusted start before any key
 *   is resolved or any document fetched; one verification has a fetch budget.
 * - D31 a key the caller supplies for a did:key issuer must be that DID's key;
 *   an unusable pinned key refuses, with no fallback.
 * - D32 grants: the ML-DSA member is checked whenever its key is known, and an
 *   earlier composite grant verifies when it is.
 * - D37 reason codes, D38 status list rules, D39 the attenuation JSON boundary.
 */
import * as crypto from 'crypto';

import { describe, expect, it } from 'vitest';

import { validateChainJson } from '../src/attenuation';
import { buildProof } from '../src/data-integrity';
import { buildDualProof, generateMLDSAKeyPair } from '../src/data-integrity-hybrid';
import { buildCompositeProof } from './composite-helper';
import { encodeEd25519Public } from '../src/multikey';
import { buildStatusListCredential, buildStatusListEntry, checkCredentialStatus, StatusList, verifyStatus } from '../src/status-list';
import {
  REASON_KEY_NOT_DID_KEY,
  REASON_NO_KEY,
  untrustedRootReason,
  Verifier,
  verify,
  verifyDelegationChain,
} from '../src/verifier';
import { newEd25519KeyPair } from '../src/ed25519-key';

type Obj = Record<string, unknown>;
const NOW = new Date('2026-06-01T00:02:00Z');
const FROM = '2026-06-01T00:00:00Z';
const UNTIL = '2026-06-01T00:05:00Z';
// These tests check other rules, so the caller vouches for the did:key issuers.
const base = { now: NOW, allowDidResolution: false, replayStore: false as const, requirePinnedDidKey: false };

interface Key {
  priv: crypto.KeyObject;
  multikey: string;
  didKey: string;
  jwk: Obj;
}

function newKey(): Key {
  const { privateKey, publicKey } = newEd25519KeyPair();
  const jwk = publicKey.export({ format: 'jwk' }) as Obj;
  const multikey = encodeEd25519Public(new Uint8Array(Buffer.from(jwk.x as string, 'base64url')));
  return { priv: privateKey, multikey, didKey: `did:key:${multikey}`, jwk };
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

function sign(cred: Obj, key: Key, proofOver: Obj = {}): Obj {
  const doc: Obj = { ...cred };
  delete doc.proof;
  const issuer = typeof doc.issuer === 'string' ? doc.issuer : key.didKey;
  const proof = buildProof(doc, { privateKey: key.priv, verificationMethod: `${issuer}#key-1`, created: new Date(FROM) });
  return { ...doc, proof: { ...proof, ...proofOver } };
}

/** root -> leaf, with the grant signed by `root` and the leaf by `leaf`. */
/**
 * The parentProofValue a delegation link carries: the first 64 characters of
 * its grant's proofValue (in a proof set, the eddsa-jcs-2022 member's).
 */
function boundTo(grant: Obj): string {
  const proofs = Array.isArray(grant.proof) ? (grant.proof as Obj[]) : [grant.proof as Obj];
  const member = proofs.find((p) => p && typeof p === 'object' && p.cryptosuite === 'eddsa-jcs-2022') ?? proofs[0];
  return String(member?.proofValue ?? '').slice(0, 64);
}

/** The fields a signer writes on a delegation link: the scope as written, and the grant's window. */
function linkFields(grant: Obj): Obj {
  return {
    intent: (grant.credentialSubject as Obj).intent,
    validFrom: grant.validFrom,
    validUntil: grant.validUntil,
  };
}

function chain(root: Key, leaf: Key, grant?: Obj, linkOver: Obj = {}): Obj {
  const g =
    grant ?? sign(unsigned(root.didKey, {}, {}, { resource: 'https://mail.example.com', delegatee: leaf.didKey }), root);
  const link = { issuer: root.didKey, subject: leaf.didKey, ...linkFields(g), parentProofValue: boundTo(g), parentCredential: g, ...linkOver };
  return sign(unsigned(leaf.didKey, {}, { delegationChain: [link] }), leaf);
}

describe('D29 null is malformed, never absent', () => {
  const k = newKey();

  it('a proof expires of null refuses', async () => {
    // Re-sign with expires: null inside the signed proof.
    const doc = unsigned(k.didKey);
    const proof = buildProof(doc, { privateKey: k.priv, verificationMethod: `${k.didKey}#key-1`, created: new Date(FROM) });
    const r = await Verifier.verify({ ...doc, proof: { ...proof, expires: null } }, undefined, 30, base);
    expect(r.reason).toBe("a proof's expires is not a valid time");
  });

  it('a delegationChain of null, {}, "", 0 or false refuses', async () => {
    for (const v of [null, {}, '', 0, false]) {
      const c = sign(unsigned(k.didKey, {}, { delegationChain: v }), k);
      expect((await Verifier.verify(c, undefined, 30, base)).reason, String(v)).toBe('malformed_delegation');
    }
    // An empty list is no chain.
    const empty = sign(unsigned(k.didKey, {}, { delegationChain: [] }), k);
    expect((await Verifier.verify(empty, undefined, 30, base)).valid).toBe(true);
  });

  it('a parentProofValue of null refuses', async () => {
    const root = newKey();
    const c = chain(root, k, undefined, { parentProofValue: null });
    expect((await verify(c, undefined, { ...base, trustedRoot: [root.didKey] })).reason).toBe('malformed_delegation');
  });

  it('a status list with a null bound refuses', async () => {
    const url = 'https://issuer.example/status/1';
    const list = buildStatusListCredential({
      issuerDid: k.didKey,
      statusList: new StatusList({ statusListId: url }),
      validFrom: new Date('2026-05-15T00:00:00Z'),
    }) as unknown as Obj;
    for (const over of [{ validUntil: null }, { validFrom: null }]) {
      const l = { ...list, ...over };
      const signed = { ...l, proof: buildProof(l, { privateKey: k.priv, verificationMethod: `${k.didKey}#key-1`, created: new Date('2026-05-15T00:00:00Z') }) };
      const cred = { issuer: k.didKey, credentialStatus: buildStatusListEntry({ statusListCredential: url, statusListIndex: 1 }) };
      const r = await checkCredentialStatus(cred, { now: NOW, fetchStatusList: async () => signed });
      expect(r.reason).toBe('status_unavailable');
    }
  });
});

describe('round 3', () => {
  const k = newKey();

  it('verifyDelegationChain refuses a delegationChain of null, like the full verifier', async () => {
    const c = sign(unsigned(k.didKey, {}, { delegationChain: null }), k);
    expect(await verifyDelegationChain(c, { ...base, trustedRoot: [k.didKey] })).toBe('malformed_delegation');
    expect((await Verifier.verify(c, undefined, 30, base)).reason).toBe('malformed_delegation');
    const none = sign(unsigned(k.didKey), k);
    expect(await verifyDelegationChain(none, base)).toBeNull();
  });

  it('only false turns replay protection off; null means the default; anything else is an error', async () => {
    const c = sign(unsigned(k.didKey), k);
    const o = { now: NOW, allowDidResolution: false, requirePinnedDidKey: false };
    expect((await verify(c, undefined, { ...o, replayStore: null })).valid).toBe(true);
    expect((await verify(c, undefined, { ...o, replayStore: null })).reason).toBe('this credential was already used');
    expect((await verify(c, undefined, { ...o, replayStore: false })).valid).toBe(true);
    for (const bad of [0, '', 'no', {}, true, 1]) {
      await expect(verify(c, undefined, { ...o, replayStore: bad as never })).rejects.toThrow(TypeError);
      await expect(new Verifier().checkVouchCredential(c, { ...o, replayStore: bad as never })).rejects.toThrow(TypeError);
    }
  });

  it('a max replay window of 0, a negative or a fraction is an error, with or without a store', async () => {
    const c = sign(unsigned(k.didKey), k);
    for (const bad of [0, -1, -3600, 1.5, Number.NaN, '60' as unknown as number]) {
      for (const replayStore of [undefined, false as const]) {
        await expect(
          Verifier.verify(c, undefined, 30, { now: NOW, allowDidResolution: false, replayStore, maxReplayWindowSeconds: bad })
        ).rejects.toThrow(TypeError);
        await expect(
          new Verifier().checkVouchCredential(c, { now: NOW, allowDidResolution: false, replayStore, maxReplayWindowSeconds: bad })
        ).rejects.toThrow(TypeError);
      }
    }
    expect((await Verifier.verify(c, undefined, 30, { ...base, maxReplayWindowSeconds: 1 })).valid).toBe(true);
  });
});

describe('D30 the chain is pre-checked before anything is fetched', () => {
  it('an untrusted start or a broken chain never resolves a key or fetches a document', async () => {
    const root = newKey();
    const leaf = newKey();
    const c = chain(root, leaf);
    let calls = 0;
    const spy = {
      keyResolver: () => {
        calls++;
        return null;
      },
      fetchDidDocument: async () => {
        calls++;
        throw new Error('no');
      },
    };
    const r = await Verifier.verify(c, undefined, 30, { ...base, ...spy, allowDidResolution: true, trustedRoot: ['did:web:other.example'] });
    expect(r.reason).toBe(untrustedRootReason(root.didKey, true));
    expect(r.reason).toBe(
      `the chain's starting point is not trusted: run \`vouch trust ${root.didKey}\` (it is not one of the trusted roots)`
    );
    const broken = JSON.parse(JSON.stringify(c));
    broken.credentialSubject.delegationChain[0].subject = 'did:key:someone-else';
    const r2 = await Verifier.verify(sign(broken, leaf), undefined, 30, { ...base, ...spy, trustedRoot: [root.didKey] });
    expect(r2.reason).toBe('delegation_subject_issuer_mismatch');
    expect(await verifyDelegationChain(c, { ...base, ...spy, trustedRoot: ['did:web:other.example'] })).toBe('untrusted_principal');
    expect(calls).toBe(0);
  });

  it('one verification stops fetching when its time budget is used up', async () => {
    const did = 'did:web:slow.example';
    const k = newKey();
    const c = sign(unsigned(did), k);
    const t = Date.now();
    const r = await Verifier.verify(c, undefined, 30, {
      now: NOW,
      replayStore: false,
      maxFetchMs: 150,
      fetchDidDocument: () => new Promise(() => {}), // never answers
    });
    expect(r.valid).toBe(false);
    expect(Date.now() - t).toBeLessThan(2000);
  });
});

describe('D31 a supplied key must be the did:key issuer\'s key', () => {
  const k = newKey();
  const other = newKey();
  const c = () => sign(unsigned(k.didKey), k);

  it('an explicit key of another key refuses even though it signed', async () => {
    // other signs a credential that claims k's did:key as issuer.
    const forged = sign(unsigned(k.didKey), other);
    expect((await Verifier.verify(forged, other.multikey, 30, base)).reason).toBe(REASON_KEY_NOT_DID_KEY);
    expect((await Verifier.verify(c(), k.multikey, 30, base)).valid).toBe(true);
  });

  it('a trusted-root key or a resolver answer for a did:key must match too', async () => {
    const forged = sign(unsigned(k.didKey), other);
    const v = new Verifier({ trustedRoot: { [k.didKey]: other.jwk as never } });
    expect((await v.checkVouchCredential(forged, base)).reason).toBe(REASON_NO_KEY);
    // The honest credential too: the pinned key is the only one used for the DID.
    expect((await v.checkVouchCredential(c(), base)).reason).toBe(REASON_NO_KEY);
    const viaResolver = await Verifier.verify(c(), undefined, 30, { ...base, keyResolver: () => other.multikey });
    expect(viaResolver.reason).toBe(REASON_NO_KEY);
  });

  it('an unusable pinned key refuses; it never falls back to the DID', async () => {
    const r = await Verifier.verify(c(), undefined, 30, { ...base, keyResolver: () => 'zNotAKey' });
    expect(r.reason).toBe(REASON_NO_KEY);
    const v = new Verifier();
    (v as unknown as { trustedKeys: Map<string, unknown> }).trustedKeys.set(k.didKey, 'garbage');
    expect((await v.checkVouchCredential(c(), base)).reason).toBe(REASON_NO_KEY);
  });

  it('a did:key that does not decode refuses', async () => {
    const bad = 'did:key:z6MkNotAValidKey';
    const cred = sign(unsigned(bad), k);
    expect((await Verifier.verify(cred, k.multikey, 30, base)).reason).toBe(REASON_KEY_NOT_DID_KEY);
    expect((await Verifier.verify(cred, undefined, 30, base)).reason).toBe(REASON_NO_KEY);
  });
});

describe('D32 grant proofs', () => {
  const root = newKey();
  const leaf = newKey();
  const ml = generateMLDSAKeyPair();
  const grantDoc = unsigned(root.didKey, {}, {}, { resource: 'https://mail.example.com', delegatee: leaf.didKey });
  const dual = {
    ...grantDoc,
    proof: buildDualProof(grantDoc, {
      ed25519PrivateKey: root.priv,
      mldsaSecretKey: ml.secretKey,
      ed25519VerificationMethod: `${root.didKey}#key-1`,
      created: new Date(FROM),
    }),
  };
  const badMl = JSON.parse(JSON.stringify(dual));
  badMl.proof[1].proofValue = 'u' + Buffer.alloc(2420, 7).toString('base64url');
  const opts = { ...base, trustedRoot: [root.didKey] };

  it('the ML-DSA member is checked with its key, and refuses the grant without one', async () => {
    const known = { ...opts, mldsaKeyResolver: (d: string) => (d === root.didKey ? ml.publicKey : null) };
    expect((await verify(chain(root, leaf, dual), undefined, known)).valid).toBe(true);
    expect((await verify(chain(root, leaf, badMl), undefined, known)).reason).toBe('delegation_signature_invalid');
    // Every proof on a grant verifies with a key the verifier knows, so an
    // ML-DSA member whose key is not known refuses the grant.
    expect((await verify(chain(root, leaf, badMl), undefined, opts)).reason).toBe('delegation_signature_invalid');
    // Required (for the grants here): refused without the key, as a missing
    // ML-DSA key, and accepted with it.
    expect(await verifyDelegationChain(chain(root, leaf, dual), { ...opts, requirePostQuantum: true })).toBe(
      'missing_mldsa_key'
    );
    expect(await verifyDelegationChain(chain(root, leaf, dual), { ...known, requirePostQuantum: true })).toBeNull();
  });

  it('a valid composite grant is refused, even when its ML-DSA-44 key is known', async () => {
    const composite = {
      ...grantDoc,
      proof: buildCompositeProof(grantDoc, {
        ed25519PrivateKey: root.priv,
        mldsaSecretKey: ml.secretKey,
        verificationMethod: `${root.didKey}#key-1`,
        created: new Date(FROM),
      }),
    };
    const known = { ...opts, mldsaKeyResolver: () => ml.publicKey };
    expect((await verify(chain(root, leaf, composite), undefined, known)).reason).toBe('delegation_signature_invalid');
    expect((await verify(chain(root, leaf, composite), undefined, opts)).reason).toBe('delegation_signature_invalid');
  });

  it('a grant proof that expired, or a member that is not an object, refuses', async () => {
    const doc: Obj = { ...grantDoc };
    const p = buildProof(doc, { privateKey: root.priv, verificationMethod: `${root.didKey}#key-1`, created: new Date(FROM) });
    // expires is part of the signed proof, so sign it in.
    const withExpires = { ...doc, proof: { ...p, expires: '2026-06-01T00:00:10Z' } };
    expect((await verify(chain(root, leaf, withExpires), undefined, opts)).reason).toBe('delegation_signature_invalid');
    const junk = { ...dual, proof: [...(dual.proof as unknown[]), 'junk'] };
    expect((await verify(chain(root, leaf, junk), undefined, opts)).reason).toBe('delegation_signature_invalid');
  });
});

describe('D37 reason codes', () => {
  it('a delegatee that is not a DID string makes the grant malformed', async () => {
    const root = newKey();
    const leaf = newKey();
    const g = sign(unsigned(root.didKey, {}, {}, { resource: 'https://mail.example.com', delegatee: 7 }), root);
    const r = await verify(chain(root, leaf, g), undefined, { ...base, trustedRoot: [root.didKey] });
    expect(r.reason).toBe('malformed_delegation');
  });
});

describe('D38 status list rules', () => {
  const k = newKey();
  const url = 'https://issuer.example/status/1';
  const listOf = () => {
    const l = buildStatusListCredential({
      issuerDid: k.didKey,
      statusList: new StatusList({ statusListId: url }),
      validFrom: new Date('2026-05-15T00:00:00Z'),
    }) as unknown as Obj;
    return l;
  };
  const entry = (over: Obj = {}) => ({ ...buildStatusListEntry({ statusListCredential: url, statusListIndex: 3 }), ...over });

  it('statusSize other than 1 refuses', () => {
    expect(verifyStatus({ credentialStatus: entry(), statusListCredential: listOf() })).toBe(false);
    expect(verifyStatus({ credentialStatus: entry({ statusSize: 1 }), statusListCredential: listOf() })).toBe(false);
    for (const size of [2, 8, '1', null]) {
      expect(() => verifyStatus({ credentialStatus: entry({ statusSize: size }), statusListCredential: listOf() })).toThrow();
    }
  });

  it("the list proof's created must be valid and its expires not passed", async () => {
    // Control: the same list, signed honestly, is checked and the bit read.
    const good = listOf();
    const goodSigned = {
      ...good,
      proof: buildProof(good, { privateKey: k.priv, verificationMethod: `${k.didKey}#key-1`, created: new Date('2026-05-15T00:00:00Z') }),
    };
    const ok = await checkCredentialStatus({ issuer: k.didKey, credentialStatus: entry() }, {
      now: NOW,
      fetchStatusList: async () => goodSigned,
    });
    expect(ok.reason).toBe('status_ok');
    for (const over of [{ created: 'yesterday' }, { expires: '2026-06-01T00:00:00Z' }, { expires: null }]) {
      const l = listOf();
      const proof = buildProof(l, { privateKey: k.priv, verificationMethod: `${k.didKey}#key-1`, created: new Date('2026-05-15T00:00:00Z') }) as unknown as Obj;
      const signed = { ...l, proof: { ...proof, ...over } };
      const r = await checkCredentialStatus({ issuer: k.didKey, credentialStatus: entry() }, {
        now: NOW,
        fetchStatusList: async () => signed,
      });
      expect(r.reason, JSON.stringify(over)).toBe('status_unavailable');
    }
  });
});

describe('D39 the attenuation JSON boundary', () => {
  const link = (extra: string) =>
    `{"chain":[{"issuer":"did:web:root","subject":"did:web:a","intent":{"action":"read"${extra}}}],"nowIso":"2026-04-26T10:00:00Z"}`;

  it('refuses a number that is not finite and a lone surrogate', () => {
    expect(JSON.parse(validateChainJson(link(''))).valid).toBe(true);
    for (const extra of [',"x":1e400', ',"x":-1e400', ',"x":"\\ud800"', ',"\\udc00":1']) {
      const v = JSON.parse(validateChainJson(link(extra)));
      expect(v.code, extra).toBe('malformed_delegation');
    }
  });
});
