/**
 * Flat delegation chains: grant digests, sub-grants that name their parent
 * grant, grant chains, and the binding rule the signer, the verifiers and the
 * fleet check share (src/grant-chain.ts). Mirrors tests/test_flat_delegation.py
 * (the Python reference) where it applies.
 *
 * Adversarial by default: spliced chains (one delegate holding grants from two
 * roots), truncated and padded chains, digests in other spellings, binding
 * fields of the wrong type, null versus absent, and hand-built chains the
 * signer would refuse.
 */

import * as crypto from 'crypto';
import * as dns from 'dns';

import {
  AgentIdentity,
  GrantDigestError,
  NAMES_PARENT_GRANT,
  REASON_PARENT_MISMATCH,
  Signer,
  Verifier,
  buildVouchCredential,
  canonicalize,
  chainBindingProblem,
  chainLinks,
  enrollDevice,
  encodeEd25519Public,
  grantChain,
  grantDigest,
  isGrantIntent,
  parentGrants,
  presentedChainProblem,
  verifyDelegatedChain,
  verifyDelegationChain,
} from '../src';
import type { VouchCredential } from '../src';
import { encodedSize } from '../src/attenuation';
import { b58encode } from '../src/multikey';
import { generateMLDSAKeyPair } from '../src/data-integrity-hybrid';
import { newEd25519KeyPair } from '../src/ed25519-key';

type Obj = Record<string, unknown>;

const CAL = 'https://calendar.example.com/team';

interface Party {
  did: string;
  multikey: string;
  signer: Signer;
}

function party(): Party {
  const { privateKey } = newEd25519KeyPair();
  const jwk = privateKey.export({ format: 'jwk' }) as { x: string };
  const multikey = encodeEd25519Public(new Uint8Array(Buffer.from(jwk.x, 'base64url')));
  const did = `did:key:${multikey}`;
  return { did, multikey, signer: new Signer({ mldsaKey: generateMLDSAKeyPair(), privateKey: jwk as never, did }) };
}

function grantIntent(delegatee: string, extra: Obj = {}): Obj {
  return { action: 'read', target: 'calendar', resource: CAL, delegatee, ...extra };
}

function read(extra: Obj = {}): Obj {
  return { action: 'read', target: 'calendar', resource: CAL, ...extra };
}

async function signAs(p: Party, intent: Obj, opts: Obj = {}): Promise<VouchCredential> {
  return p.signer.sign({ intent: intent as never, ...opts });
}

function deep<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function subjectOf(cred: unknown): Obj {
  return (cred as Obj).credentialSubject as Obj;
}

let parties: Record<'root' | 'root2' | 'a' | 'b' | 'c' | 'mallory', Party>;
let g1: VouchCredential;
let g2: VouchCredential;
let bChain: VouchCredential[];

beforeEach(async () => {
  parties = { root: party(), root2: party(), a: party(), b: party(), c: party(), mallory: party() };
  // root -> a -> b, through the signer: g2 names g1 by digest.
  g1 = await signAs(parties.root, grantIntent(parties.a.did), { validSeconds: 3600 });
  g2 = await signAs(parties.a, grantIntent(parties.b.did), { parentCredential: g1, validSeconds: 3600 });
  bChain = grantChain(g1, g2);
});

/** The reason code, after checking every full verifier path agrees. */
async function verifyAll(cred: unknown, holder: Party, roots: string[]): Promise<string | null> {
  const reason = await verifyDelegationChain(cred as Obj, { trustedRoot: roots });
  const opts = { trustedRoot: roots, replayStore: false as const };
  const explicit = await Verifier.verify(cred as Obj, holder.multikey, 30, opts);
  const instance = await new Verifier().checkVouchCredential(cred as Obj, { ...opts, allowDidResolution: false });
  for (const r of [explicit, instance]) {
    expect(r.valid, r.reason).toBe(reason === null);
    if (reason === REASON_PARENT_MISMATCH || reason === 'malformed_delegation') expect(r.reason).toBe(reason);
  }
  return reason;
}

/** The links for `grants` (a deep copy, safe to edit). */
function linksFor(grants: unknown[]): Obj[] {
  return deep(chainLinks(grants as Obj[], read()));
}

/** A credential by `holder` over a chain put together by hand. */
async function forge(holder: Party, links: unknown[]): Promise<VouchCredential> {
  return holder.signer.sign({ intent: read() as never, delegationChain: links as never });
}

/** A grant by `p` whose credentialSubject carries `fields` as given. */
async function withSubject(p: Party, intent: Obj, fields: Obj = {}): Promise<Obj> {
  const cred = buildVouchCredential({ issuerDid: p.did, intent: intent as never, validSeconds: 600 }) as unknown as Obj;
  Object.assign(cred.credentialSubject as Obj, fields);
  return p.signer.attachProof(cred);
}

function link(parent: Obj, subject: string, intent: Obj): Obj {
  return {
    issuer: parent.issuer,
    subject,
    intent,
    validFrom: parent.validFrom,
    validUntil: parent.validUntil,
    parentProofValue: ((parent.proof as Obj).proofValue as string).slice(0, 64),
    parentCredential: parent,
  };
}

/** The older nested form: the parent's own embedded chain, then a link to it. */
function nestedChain(holder: Party, parent: Obj, intent: Obj): Obj[] {
  const above = (subjectOf(parent).delegationChain as Obj[] | undefined) ?? [];
  return [...above, link(parent, holder.did, intent)];
}

function b64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

// ---------------------------------------------------------------------------
// grantDigest
// ---------------------------------------------------------------------------

describe('grantDigest', () => {
  test('is the multibase multihash SHA-256 of the JCS form', () => {
    const hash = crypto.createHash('sha256').update(canonicalize(g1)).digest();
    const expected = 'u' + b64url(new Uint8Array([0x12, 0x20, ...hash]));
    expect(grantDigest(g1)).toBe(expected);
    expect(expected).toHaveLength(47);
    expect(expected).not.toContain('=');
  });

  test('ignores key order and covers the proof', () => {
    const reversed = Object.fromEntries(Object.entries(deep(g1)).reverse());
    expect(grantDigest(reversed)).toBe(grantDigest(g1));
    const edited = deep(g1) as unknown as Obj;
    const proof = edited.proof as Obj;
    const value = proof.proofValue as string;
    proof.proofValue = value.slice(0, -1) + (value.endsWith('2') ? '3' : '2');
    expect(grantDigest(edited)).not.toBe(grantDigest(g1));
  });

  const noJcs: Array<[string, unknown]> = [
    ['nan', { n: NaN }],
    ['infinity', { n: Infinity }],
    ['lone_surrogate', { s: '\ud800' }],
    ['not_json', { x: () => 1 }],
    ['symbol', { x: Symbol('s') }],
    ['list', ['not', 'an', 'object']],
    ['string', 'a string'],
    ['null', null],
  ];
  for (const [name, grant] of noJcs) {
    test(`refuses what has no JCS form: ${name}`, () => {
      expect(() => grantDigest(grant)).toThrow(GrantDigestError);
      expect(new GrantDigestError('x')).toBeInstanceOf(Error);
    });
  }

  test('an undefined member is not signed, so it is not hashed either', () => {
    const withUndefined = { ...deep(g1), extra: undefined };
    expect(grantDigest(withUndefined)).toBe(grantDigest(g1));
  });

  test('a grant without a JCS form is malformed in the binding rule', async () => {
    // Reached directly (the verifiers' size guard refuses such a chain first).
    const links = linksFor(bChain);
    subjectOf(links[0].parentCredential).extra = NaN;
    expect(chainBindingProblem(links)).toBe('malformed_delegation');
    const cred = { credentialSubject: { delegationChain: links } };
    expect(await verifyDelegationChain(cred, { trustedRoot: ['did:key:z'] })).toBe('malformed_delegation');
  });
});

// ---------------------------------------------------------------------------
// What the signer writes
// ---------------------------------------------------------------------------

describe('what the signer writes', () => {
  test('a sub-grant is bare and names its parent', async () => {
    expect(subjectOf(g2).delegationChain).toBeUndefined();
    expect(subjectOf(g2).parentGrantDigest).toBe(grantDigest(g1));
    // A sub-grant of a sub-grant names its direct parent, not the root.
    const g3 = await signAs(parties.b, grantIntent(parties.c.did), { parentCredential: bChain });
    expect(subjectOf(g3).parentGrantDigest).toBe(grantDigest(g2));
    expect(subjectOf(g3).delegationChain).toBeUndefined();
    // A root grant carries neither binding.
    expect('parentGrantDigest' in subjectOf(g1)).toBe(false);
    expect('delegationChain' in subjectOf(g1)).toBe(false);
  });

  test('the post-quantum path writes the same bare sub-grant', async () => {
    const g3 = await parties.b.signer.signPostQuantum({
      intent: grantIntent(parties.c.did) as never,
      parentCredential: bChain,
    });
    expect(subjectOf(g3).parentGrantDigest).toBe(grantDigest(g2));
    expect(subjectOf(g3).delegationChain).toBeUndefined();
    const leaf = await parties.b.signer.signPostQuantum({ intent: read() as never, parentCredential: bChain });
    expect((subjectOf(leaf).delegationChain as Obj[]).map((l) => l.parentCredential)).toEqual([g1, g2]);
  });

  test('a credential gets one link per grant in the existing shape', async () => {
    const leaf = await signAs(parties.b, read({ resource: `${CAL}/events` }), { parentCredential: bChain });
    const subject = subjectOf(leaf);
    expect('parentGrantDigest' in subject).toBe(false);
    const links = subject.delegationChain as Obj[];
    expect(links.map((l) => l.parentCredential)).toEqual([g1, g2]);
    const nextIntents = [subjectOf(g2).intent, subject.intent];
    [g1, g2].forEach((grant, i) => {
      const l = links[i];
      expect(new Set(Object.keys(l))).toEqual(
        new Set(['issuer', 'subject', 'intent', 'validFrom', 'validUntil', 'parentProofValue', 'parentCredential'])
      );
      expect(l.issuer).toBe(grant.issuer);
      expect(l.subject).toBe((subjectOf(grant).intent as Obj).delegatee);
      expect(l.intent).toEqual(nextIntents[i]);
      expect(l.validFrom).toBe(grant.validFrom);
      expect(l.validUntil).toBe(grant.validUntil);
      expect(l.parentProofValue).toBe(((grant.proof as Obj).proofValue as string).slice(0, 64));
      // Grants are bare: nothing nests inside them.
      expect(subjectOf(l.parentCredential).delegationChain).toBeUndefined();
    });
    expect(await verifyAll(leaf, parties.b, [parties.root.did])).toBeNull();
  });

  test('size grows by one grant per hop and depth stays constant', async () => {
    const depth = (v: unknown, d = 0): number =>
      v !== null && typeof v === 'object'
        ? Math.max(d + 1, ...Object.values(v as Obj).map((x) => depth(x, d + 1)))
        : d;
    const sizes: number[] = [];
    const depths: number[] = [];
    for (const n of [2, 3, 6]) {
      const signers = Array.from({ length: n + 1 }, () => party());
      let grants: VouchCredential[] = [
        await signAs(signers[0], grantIntent(signers[1].did), { validSeconds: 3600 }),
      ];
      for (let i = 1; i < n; i++) {
        const sub = await signAs(signers[i], grantIntent(signers[i + 1].did), { parentCredential: grants });
        grants = grantChain(grants, sub);
      }
      const leaf = await signAs(signers[n], read(), { parentCredential: grants });
      sizes.push(encodedSize(subjectOf(leaf).delegationChain));
      depths.push(depth(leaf));
      expect(await verifyAll(leaf, signers[n], [signers[0].did])).toBeNull();
    }
    expect(depths[0]).toBe(depths[1]);
    expect(depths[1]).toBe(depths[2]);
    const perHop = (sizes[2] - sizes[1]) / 3;
    expect(Math.abs(sizes[1] - sizes[0] - perHop)).toBeLessThan(64); // linear, not doubling
  });

  test('signing under an older nested grant copies its chain verbatim', async () => {
    const { root, a, b, c } = parties;
    const nested = nestedChain(a, g1 as unknown as Obj, grantIntent(b.did));
    const older = buildVouchCredential({
      issuerDid: a.did,
      intent: grantIntent(b.did) as never,
      validSeconds: 3000,
      delegationChain: nested as never,
    }) as unknown as Obj;
    const g2Old = (await a.signer.attachProof(older)) as unknown as VouchCredential;
    // A credential under the older grant alone reads as before.
    let leaf = await signAs(b, read(), { parentCredential: g2Old });
    expect((subjectOf(leaf).delegationChain as Obj[])[0]).toEqual(nested[0]);
    expect(await verifyAll(leaf, b, [root.did])).toBeNull();
    // A flat sub-grant under it, and a credential under the mixed chain.
    const g3 = await signAs(b, grantIntent(c.did), { parentCredential: g2Old });
    expect(subjectOf(g3).parentGrantDigest).toBe(grantDigest(g2Old));
    const mixed = grantChain(g2Old, g3);
    expect(mixed).toEqual([g1, g2Old, g3]);
    leaf = await signAs(c, read(), { parentCredential: mixed });
    expect((subjectOf(leaf).delegationChain as Obj[])[0]).toEqual(nested[0]);
    expect(await verifyAll(leaf, c, [root.did])).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// What the signer refuses
// ---------------------------------------------------------------------------

describe('what the signer refuses', () => {
  test('a sub-grant alone is refused with the whole chain asked for', async () => {
    await expect(signAs(parties.b, read(), { parentCredential: g2 })).rejects.toThrow(
      new Error('this grant names a parent grant; pass the whole grant chain (a list, root first)')
    );
    expect(NAMES_PARENT_GRANT).toBe(
      'this grant names a parent grant; pass the whole grant chain (a list, root first)'
    );
    // A digest of null is still a digest (null is never absent).
    const nullDigest = { ...deep(g1), credentialSubject: { ...subjectOf(g1), parentGrantDigest: null } };
    expect(() => parentGrants(nullDigest)).toThrow(NAMES_PARENT_GRANT);
  });

  test('a spliced grant chain is refused', async () => {
    // a holds grants from two roots; its sub-grant under root2 cannot be
    // passed off under root's grant.
    const { root2, a, b } = parties;
    const g1Other = await signAs(root2, grantIntent(a.did), { validSeconds: 3600 });
    const g2Other = await signAs(a, grantIntent(b.did), { parentCredential: g1Other });
    await expect(signAs(b, read(), { parentCredential: [g1, g2Other] })).rejects.toThrow(
      'Delegation refused: grant 2 of the grant chain is not bound to the grant before it (delegation_parent_mismatch)'
    );
    expect(() => grantChain(g1, g2Other)).toThrow(/not bound/);
  });

  test('chains that do not follow on are refused', async () => {
    const { b, mallory } = parties;
    await expect(signAs(b, read(), { parentCredential: [g2, g1] })).rejects.toThrow(/names delegatee/);
    await expect(signAs(mallory, read(), { parentCredential: bChain })).rejects.toThrow(/not this signer/);
    await expect(signAs(b, read(), { parentCredential: [] })).rejects.toThrow(
      'Delegation refused: the grant chain is empty'
    );
    await expect(signAs(b, read(), { parentCredential: [g1, 'g2'] })).rejects.toThrow(
      'Delegation refused: every grant in the grant chain must be an object'
    );
    await expect(signAs(b, read(), { parentCredential: 'g1' })).rejects.toThrow(TypeError);
    // A falsy parent is still a parent, never "no parent".
    await expect(signAs(b, read(), { parentCredential: 0 })).rejects.toThrow(TypeError);
    // A truncated chain: the sub-grant presented first.
    await expect(signAs(b, read(), { parentCredential: [g2] })).rejects.toThrow(/grant 1 .* not bound/);
    const unsigned = deep(g1) as unknown as Obj;
    delete unsigned.proof;
    await expect(signAs(b, read(), { parentCredential: [unsigned, g2] })).rejects.toThrow(
      'Delegation refused: the parent grant is not a signed credential'
    );
    // An older grant whose embedded chain is not a list of links with grants.
    const badEmbedded = { ...deep(g1), credentialSubject: { ...subjectOf(g1), delegationChain: null } };
    expect(() => parentGrants(badEmbedded)).toThrow("the parent grant's delegationChain is not a list");
    const noGrant = { ...deep(g1), credentialSubject: { ...subjectOf(g1), delegationChain: [{ issuer: 'x' }] } };
    expect(() => parentGrants(noGrant)).toThrow('carries no signed grant');
    // A chain whose older nested grant embeds other grants than the ones before it.
    const nested = nestedChain(parties.a, g1 as unknown as Obj, grantIntent(b.did));
    const older = (await parties.a.signer.attachProof(
      buildVouchCredential({
        issuerDid: parties.a.did,
        intent: grantIntent(b.did) as never,
        validSeconds: 600,
        delegationChain: nested as never,
      }) as unknown as Obj
    )) as unknown as VouchCredential;
    const otherRoot = await signAs(parties.root, grantIntent(parties.a.did), { validSeconds: 3600 });
    await expect(signAs(b, read(), { parentCredential: [otherRoot, older] })).rejects.toThrow(
      'Delegation refused: grant 2 of the grant chain embeds a chain that is not the grants before it'
    );
  });

  test('non-expansion is against the whole chain', async () => {
    // The root's cap binds two hops down even when a's grant says nothing.
    const { root, a, b } = parties;
    const capped = await signAs(root, grantIntent(a.did, { policy: { maxSpend: 50 } }), { validSeconds: 3600 });
    const sub = await signAs(a, grantIntent(b.did), { parentCredential: capped });
    const chain = grantChain(capped, sub);
    expect(await signAs(b, read({ amount: 40 }), { parentCredential: chain })).toBeTruthy();
    await expect(signAs(b, read({ amount: 80 }), { parentCredential: chain })).rejects.toThrow(
      /and the parent grant allows at most 50 \(maxSpend\)/
    );
    await expect(
      signAs(b, read({ resource: 'https://calendar.example.com' }), { parentCredential: chain })
    ).rejects.toThrow(/resource-narrowing/);
    await expect(signAs(a, grantIntent(b.did, { action: 'delete' }), { parentCredential: capped })).rejects.toThrow(
      /non-expansion.*action/
    );
  });

  test('the window is clamped to the last grant', async () => {
    const { root, a, b } = parties;
    const short = await signAs(a, grantIntent(b.did), { parentCredential: g1, validSeconds: 600 });
    const leaf = await signAs(b, read(), { parentCredential: grantChain(g1, short), validSeconds: 86400 });
    const leafUntil = Date.parse(leaf.validUntil);
    const grantUntil = Date.parse(short.validUntil);
    expect(leafUntil).toBeLessThanOrEqual(grantUntil);
    expect(leafUntil).toBeGreaterThanOrEqual(grantUntil - 2000);
    const old = await signAs(root, grantIntent(a.did), {
      validFrom: new Date(Date.now() - 86400_000),
      validSeconds: 60,
    });
    await expect(signAs(a, grantIntent(b.did), { parentCredential: old })).rejects.toThrow(/expired/);
  });

  test('grantChain checks what it hands on', async () => {
    const { a, b, c } = parties;
    expect(grantChain(g1, g2)).toEqual([g1, g2]);
    expect(grantChain([g1], g2)).toEqual([g1, g2]);
    const leaf = await signAs(b, read(), { parentCredential: bChain });
    expect(() => grantChain(bChain, leaf)).toThrow(
      'this credential names no delegatee, so nobody can sign under it'
    );
    const stray = await signAs(c, grantIntent(a.did));
    expect(() => grantChain(bChain, stray)).toThrow(/names delegatee/);
    expect(() => grantChain(g2, g2)).toThrow(NAMES_PARENT_GRANT);
    expect(() => grantChain(g1, 'g2' as never)).toThrow(TypeError);
    expect(isGrantIntent(subjectOf(g2).intent)).toBe(true);
    expect(isGrantIntent(read())).toBe(false);
    expect(isGrantIntent(read({ delegatee: '' }))).toBe(false);
  });

  test('buildVouchCredential never writes both bindings', () => {
    expect(() =>
      buildVouchCredential({
        issuerDid: 'did:key:z',
        intent: grantIntent('did:key:y') as never,
        delegationChain: [{ issuer: 'x' }] as never,
        parentGrantDigest: grantDigest(g1),
      })
    ).toThrow(/never both/);
    expect(() =>
      buildVouchCredential({ issuerDid: 'did:key:z', intent: grantIntent('did:key:y') as never, parentGrantDigest: '' })
    ).toThrow(/digest string/);
  });

  test('AgentIdentity.delegate takes a parent, and AgentIdentity.sign takes a grant chain', async () => {
    const root = await AgentIdentity.create(undefined, { persist: false });
    const a = await AgentIdentity.create(undefined, { persist: false });
    const { b, c } = parties;
    const first = await root.delegate({ action: 'read', target: 'calendar', resource: CAL, to: a.did, validSeconds: 900 });
    const sub = await a.delegate({
      action: 'read',
      target: 'calendar',
      resource: `${CAL}/events`,
      to: b.did,
      parentCredential: first,
    });
    expect(subjectOf(sub).parentGrantDigest).toBe(grantDigest(first));
    const leaf = await signAs(b, read({ resource: `${CAL}/events/1` }), { parentCredential: grantChain(first, sub) });
    const r = await Verifier.verify(leaf, undefined, 30, { trustedRoot: [root.did], replayStore: false });
    expect(r.valid, r.reason).toBe(true);
    expect(r.passport!.delegationChain.map((l) => l.issuer)).toEqual([root.did, a.did]);
    const g3 = await a.sign({
      intent: grantIntent(c.did, { resource: `${CAL}/events` }) as never,
      parentCredential: [first],
    });
    expect(subjectOf(g3).parentGrantDigest).toBe(grantDigest(first));
  });
});

// ---------------------------------------------------------------------------
// The binding rule at verification
// ---------------------------------------------------------------------------

describe('the binding rule at verification', () => {
  test('splicing (one delegate, two roots) is refused', async () => {
    // a holds a grant from root and one from root2. b's grant from a was made
    // under root2's grant; b presents it under root's grant.
    const { root, root2, a, b } = parties;
    const g1Other = await signAs(root2, grantIntent(a.did), { validSeconds: 3600 });
    const g2Other = await signAs(a, grantIntent(b.did), { parentCredential: g1Other });
    const honest = await signAs(b, read(), { parentCredential: grantChain(g1Other, g2Other) });
    expect(await verifyAll(honest, b, [root2.did])).toBeNull();
    // Every other check passes: continuity, the trusted start, each signature.
    const forged = await forge(b, linksFor([g1, g2Other]));
    expect(await verifyAll(forged, b, [root.did])).toBe(REASON_PARENT_MISMATCH);
  });

  test('a standalone grant cannot be slotted in', async () => {
    const loose = await signAs(parties.a, grantIntent(parties.b.did), { validSeconds: 600 });
    const forged = await forge(parties.b, linksFor([g1, loose]));
    expect(await verifyAll(forged, parties.b, [parties.root.did])).toBe(REASON_PARENT_MISMATCH);
  });

  test('the first grant must be a root grant', async () => {
    // Dropping the root grant and trusting a does not help.
    const forged = await forge(parties.b, linksFor(bChain).slice(1));
    expect(await verifyAll(forged, parties.b, [parties.a.did])).toBe(REASON_PARENT_MISMATCH);
  });

  const wrongTypes: Array<[string, Obj, string]> = [
    ['digest_null', { parentGrantDigest: null }, 'malformed_delegation'],
    ['digest_number', { parentGrantDigest: 7 }, 'malformed_delegation'],
    ['digest_list', { parentGrantDigest: ['u'] }, 'malformed_delegation'],
    ['digest_true', { parentGrantDigest: true }, 'malformed_delegation'],
    ['digest_object', { parentGrantDigest: {} }, 'malformed_delegation'],
    ['chain_null', { delegationChain: null }, 'malformed_delegation'],
    ['chain_object', { delegationChain: {} }, 'malformed_delegation'],
    ['chain_string', { delegationChain: '' }, 'malformed_delegation'],
    ['digest_empty_string', { parentGrantDigest: '' }, REASON_PARENT_MISMATCH],
    ['chain_empty_no_digest', { delegationChain: [] }, REASON_PARENT_MISMATCH],
  ];
  for (const [name, fields, reason] of wrongTypes) {
    test(`binding fields of the wrong type: ${name}`, async () => {
      const sub = await withSubject(parties.a, grantIntent(parties.b.did), fields);
      const forged = await forge(parties.b, linksFor([g1, sub]));
      expect(await verifyAll(forged, parties.b, [parties.root.did])).toBe(reason);
    });
  }

  test('the right digest with an empty embedded chain binds', async () => {
    const sub = await withSubject(parties.a, grantIntent(parties.b.did), {
      parentGrantDigest: grantDigest(g1),
      delegationChain: [],
    });
    const forged = await forge(parties.b, linksFor([g1, sub]));
    expect(await verifyAll(forged, parties.b, [parties.root.did])).toBeNull();
  });

  test('digest spellings of the right hash are refused', async () => {
    const hash = crypto.createHash('sha256').update(canonicalize(g1)).digest();
    const multihash = new Uint8Array([0x12, 0x20, ...hash]);
    const right = grantDigest(g1);
    const spellings: Array<[string, string]> = [
      ['base58btc', 'z' + b58encode(multihash)],
      ['base64url_padded', 'u' + Buffer.from(multihash).toString('base64').replace(/\+/g, '-').replace(/\//g, '_')],
      ['base64_standard', 'm' + Buffer.from(multihash).toString('base64')],
      ['base16_upper', 'F' + Buffer.from(multihash).toString('hex').toUpperCase()],
      ['base16_lower', 'f' + Buffer.from(multihash).toString('hex')],
      ['no_multihash_prefix', 'u' + b64url(new Uint8Array(hash))],
      ['other_multihash_code', 'u' + b64url(new Uint8Array([0x16, 0x20, ...hash]))],
      ['upper_case', right.toUpperCase()],
      ['one_pad', right + '='],
      ['surrounding_space', ` ${right} `],
      ['trailing_newline', `${right}\n`],
      ['no_multibase_prefix', right.slice(1)],
    ];
    for (const [how, value] of spellings) {
      expect(value, how).not.toBe(right);
      const sub = await withSubject(parties.a, grantIntent(parties.b.did), { parentGrantDigest: value });
      const forged = await forge(parties.b, linksFor([g1, sub]));
      expect(await verifyAll(forged, parties.b, [parties.root.did]), how).toBe(REASON_PARENT_MISMATCH);
    }
    const sub = await withSubject(parties.a, grantIntent(parties.b.did), { parentGrantDigest: right });
    expect(await verifyAll(await forge(parties.b, linksFor([g1, sub])), parties.b, [parties.root.did])).toBeNull();
  });

  test('both bindings on one grant are malformed', async () => {
    const nested = nestedChain(parties.a, g1 as unknown as Obj, grantIntent(parties.b.did));
    const sub = await withSubject(parties.a, grantIntent(parties.b.did), {
      parentGrantDigest: grantDigest(g1),
      delegationChain: nested,
    });
    const forged = await forge(parties.b, linksFor([g1, sub]));
    expect(await verifyAll(forged, parties.b, [parties.root.did])).toBe('malformed_delegation');
  });

  test('an older embedded chain must match the links before it', async () => {
    const { root, root2, a, b } = parties;
    const g1Other = await signAs(root2, grantIntent(a.did), { validSeconds: 3600 });
    const underOther = await withSubject(a, grantIntent(b.did), {
      delegationChain: nestedChain(a, g1Other as unknown as Obj, grantIntent(b.did)),
    });
    const links = [link(g1 as unknown as Obj, a.did, grantIntent(b.did)), link(underOther, b.did, read())];
    expect(await verifyAll(await forge(b, links), b, [root.did])).toBe(REASON_PARENT_MISMATCH);
    // The same older grant under its own root's grant binds.
    const honestLinks = [link(g1Other as unknown as Obj, a.did, grantIntent(b.did)), link(underOther, b.did, read())];
    expect(await verifyAll(await forge(b, honestLinks), b, [root2.did])).toBeNull();
  });

  test('the first failing link decides', async () => {
    // A mismatch at link 2 wins over a malformed digest at link 3.
    const { a, b, c } = parties;
    const loose = await withSubject(a, grantIntent(b.did));
    const bad = await withSubject(b, grantIntent(c.did), { parentGrantDigest: null });
    expect(chainBindingProblem(linksFor([g1, loose, bad]))).toBe(REASON_PARENT_MISMATCH);
    expect(chainBindingProblem(linksFor([g1, g2, bad]))).toBe('malformed_delegation');
    // Called directly, a link without its grant is malformed.
    expect(chainBindingProblem([{ issuer: 'x', subject: 'y' }])).toBe('malformed_delegation');
    expect(chainBindingProblem([])).toBeNull();
  });

  test('binding runs before any key is resolved or fetched', async () => {
    // A spliced chain whose root is a did:web is refused without a fetch.
    const links = linksFor(bChain);
    subjectOf(links[1].parentCredential).parentGrantDigest = 'u' + 'A'.repeat(46);
    const rootDid = 'did:web:root.example';
    links[0].issuer = rootDid;
    (links[0].parentCredential as Obj).issuer = rootDid;
    const noLookup = () => {
      throw new Error('a key was looked up');
    };
    const noFetch = async () => {
      throw new Error('a document was fetched');
    };
    const forged = await forge(parties.b, links);
    expect(
      await verifyDelegationChain(forged as unknown as Obj, {
        trustedRoot: [rootDid],
        keyResolver: noLookup,
        allowDidResolution: true,
        fetchDidDocument: noFetch,
      })
    ).toBe(REASON_PARENT_MISMATCH);
    const outcome = await new Verifier().checkVouchCredential(forged, {
      trustedRoot: [rootDid],
      keyResolver: noLookup,
      allowDidResolution: true,
      fetchDidDocument: noFetch,
      replayStore: false,
    });
    expect(outcome.valid).toBe(false);
    expect(outcome.reason).toBe(REASON_PARENT_MISMATCH);
  });

  test('a tampered grant is refused either way', async () => {
    const leaf = await signAs(parties.b, read(), { parentCredential: bChain });
    let links = deep(subjectOf(leaf).delegationChain as Obj[]);
    (subjectOf(links[0].parentCredential).intent as Obj).action = ['read', 'delete'];
    expect(await verifyAll(await forge(parties.b, links), parties.b, [parties.root.did])).toBe(REASON_PARENT_MISMATCH);
    links = deep(subjectOf(leaf).delegationChain as Obj[]);
    (subjectOf(links[1].parentCredential).intent as Obj).action = 'update';
    expect(await verifyAll(await forge(parties.b, links), parties.b, [parties.root.did])).toBe(
      'delegation_signature_invalid'
    );
  });

  test('a link without its grant still reads as unsigned', async () => {
    const links = linksFor(bChain);
    delete links[1].parentCredential;
    expect(await verifyAll(await forge(parties.b, links), parties.b, [parties.root.did])).toBe(
      'delegation_link_unsigned'
    );
    // A grant that is not an object is left to the per-link checks the same way.
    const notObject = linksFor(bChain);
    notObject[1].parentCredential = [g2];
    expect(await verifyAll(await forge(parties.b, notObject), parties.b, [parties.root.did])).toBe(
      'delegation_link_unsigned'
    );
  });

  test('a link padded with an extra grant is refused', async () => {
    // A third link that repeats b's grant does not bind to the link before it.
    const links = linksFor(bChain);
    const extra = deep(links[1]);
    extra.issuer = parties.b.did;
    const padded = [...links, extra];
    expect(chainBindingProblem(padded)).toBe(REASON_PARENT_MISMATCH);
  });
});

// ---------------------------------------------------------------------------
// Fleet chains
// ---------------------------------------------------------------------------

describe('fleet chains', () => {
  async function fleet() {
    const { root, a, b } = parties;
    const g1Other = await signAs(root, grantIntent(a.did), { validSeconds: 3600 });
    const leaf = await signAs(b, read(), { parentCredential: bChain });
    const roots = { [root.did]: root.multikey };
    return { g1Other, leaf, roots };
  }

  test('a bound chain is accepted', async () => {
    const { leaf, roots } = await fleet();
    const result = await verifyDelegatedChain([g1, g2, leaf], { trustedRoot: roots, replayStore: false });
    expect(result.ok, result.reason).toBe(true);
    expect(presentedChainProblem([g1, g2, leaf])).toBeNull();
  });

  test('a digest mismatch is refused', async () => {
    const { g1Other, leaf, roots } = await fleet();
    const result = await verifyDelegatedChain([g1Other, g2, leaf], { trustedRoot: roots, replayStore: false });
    expect(result.ok).toBe(false);
    expect(result.reason).toBe('credential 1: delegation_parent_mismatch');
  });

  test('a first credential that names a parent is refused', async () => {
    const { leaf } = await fleet();
    const result = await verifyDelegatedChain([g2, leaf], {
      trustedRoot: { [parties.a.did]: parties.a.multikey },
      replayStore: false,
    });
    expect(result.reason).toBe('credential 0: delegation_parent_mismatch');
  });

  test('a digest that is not a string is refused', async () => {
    const { leaf, roots } = await fleet();
    for (const value of [{ u: 1 }, null, 5, ['u']]) {
      const sub = await withSubject(parties.a, grantIntent(parties.b.did), { parentGrantDigest: value });
      const result = await verifyDelegatedChain([g1, sub, leaf], { trustedRoot: roots, replayStore: false });
      expect(result.reason).toBe('credential 1: malformed_delegation');
    }
    // Credential 0's digest type is checked before its place.
    const first = await withSubject(parties.root, grantIntent(parties.a.did), { parentGrantDigest: null });
    expect(presentedChainProblem([first])).toEqual([0, 'malformed_delegation']);
  });

  test('the binding is checked before any credential is verified', async () => {
    // An unsigned, untrusted pair is still refused for its binding first.
    const fake = { credentialSubject: { parentGrantDigest: 'uX' } };
    const result = await verifyDelegatedChain([{ issuer: 'did:key:z' }, fake], { trustedRoot: {}, replayStore: false });
    expect(result.reason).toBe('credential 1: delegation_parent_mismatch');
    // A previous credential with no JCS form is malformed, not a crash.
    expect(presentedChainProblem([{ n: NaN }, fake])).toEqual([1, 'malformed_delegation']);
    // An entry that is not an object is malformed, as in Python (the fleet
    // verifier refuses it first, by name).
    expect(presentedChainProblem(['x', null, 3])).toEqual([0, 'malformed_delegation']);
    expect(presentedChainProblem([{}, null])).toEqual([1, 'malformed_delegation']);
  });

  test('a grant that leaves out the target is checked in the grant role', async () => {
    const { root, a } = parties;
    const grant = await signAs(root, { action: 'read', resource: CAL, delegatee: a.did });
    const leaf = await signAs(a, read(), { parentCredential: grant });
    const result = await verifyDelegatedChain([grant, leaf], {
      trustedRoot: { [root.did]: root.multikey },
      replayStore: false,
    });
    expect(result.ok, result.reason).toBe(true);
  });

  test('a link to an issuer the grant above never named fetches nothing', async () => {
    const { root, a } = parties;
    const grant = await signAs(root, grantIntent(a.did), { validSeconds: 3600 });
    const evilDid = 'did:web:evil.example';
    const evilSigner = new Signer({
      privateKey: newEd25519KeyPair().privateKey.export({ format: 'jwk' }) as never,
      did: evilDid,
    });
    const unsigned = buildVouchCredential({
      issuerDid: evilDid,
      intent: read() as never,
      validSeconds: 600,
      credentialStatus: {
        type: 'BitstringStatusListEntry',
        statusPurpose: 'revocation',
        statusListIndex: '0',
        statusListCredential: 'https://evil.example/status/1',
      } as never,
    }) as unknown as Obj;
    (unsigned.credentialSubject as Obj).parentGrantDigest = grantDigest(grant as never);
    const evil = await evilSigner.attachProof(unsigned);
    const fetchSpy = vi.spyOn(dns.promises, 'lookup').mockImplementation(async () => {
      throw new Error('nothing may be fetched');
    });
    try {
      const result = await verifyDelegatedChain([grant, evil], {
        trustedRoot: { [root.did]: root.multikey },
        allowDidResolution: true,
        replayStore: false,
      });
      expect(fetchSpy).not.toHaveBeenCalled();
      expect(result.ok).toBe(false);
      expect(result.reason).toContain('is not the delegatee');
    } finally {
      fetchSpy.mockRestore();
    }
  });

  test('a credential without a digest is read as before', async () => {
    const { root, a } = parties;
    const grant = await enrollDevice(root.signer, {
      deviceDid: a.did,
      action: 'read',
      target: 'calendar',
      resource: CAL,
    });
    const action = await signAs(a, read(), { parentCredential: grant });
    const result = await verifyDelegatedChain([grant, action], {
      trustedRoot: { [root.did]: root.multikey },
      replayStore: false,
    });
    expect(result.ok, result.reason).toBe(true);
  });
});

describe('a grant back to someone in the chain', () => {
  it('is refused at signing, and onward grants and the leaf are still issued', async () => {
    // Back to the root, back to an earlier holder, and to the signer itself.
    for (const back of [parties.root.did, parties.a.did, parties.b.did]) {
      await expect(signAs(parties.b, grantIntent(back), { parentCredential: bChain })).rejects.toThrow(
        /delegation_cycle/,
      );
    }
    await expect(signAs(parties.root, grantIntent(parties.root.did))).rejects.toThrow(/delegation_cycle/);
    expect((await signAs(parties.b, grantIntent(parties.c.did), { parentCredential: bChain })).proof).toBeTruthy();
    expect((await signAs(parties.b, read(), { parentCredential: bChain })).proof).toBeTruthy();
  });
});
