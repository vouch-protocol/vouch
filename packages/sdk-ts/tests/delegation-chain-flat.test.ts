/**
 * Flat delegation chains against the shared vectors
 * (test-vectors/delegation-chain/flat.json), all four sections. Mirrors
 * tests/test_flat_delegation_vectors.py (the Python reference).
 *
 * The `generated` section (and the concrete flat_N_links cases) are rebuilt
 * here from the construction the file's `generator` entry spells out, through
 * this SDK's own Signer for every sub-grant and credential signed under a
 * grant chain, so the TypeScript signer is held to the Python one byte for
 * byte.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import {
  Signer,
  Verifier,
  buildVouchCredential,
  canonicalizeToString,
  codeFor,
  encodeEd25519Public,
  grantDigest,
  presentedChainProblem,
  verifyDelegatedChain,
  verifyDelegationChain,
} from '../src';
import { encodedSize } from '../src/attenuation';
import { buildProof, signerVerificationMethod } from '../src/data-integrity';

type Obj = Record<string, unknown>;

const FOLDER = path.join(__dirname, '..', '..', '..', 'test-vectors', 'delegation-chain');
const FILE = path.join(FOLDER, 'flat.json');
const FLAT = JSON.parse(fs.readFileSync(FILE, 'utf-8')) as {
  description: string;
  spec: string;
  version: string;
  generator: Obj;
  digests: Array<{ name: string; note: string; grant: Obj; digest: string }>;
  cases: Array<{
    name: string;
    note: string;
    now: string;
    trustedRoots: string[];
    credential: Obj;
    expected: string | null;
  }>;
  generated: Array<{
    name: string;
    note: string;
    form: 'flat' | 'nested';
    links: number;
    now: string;
    trustedRoots: string[];
    expectedChainBytes: number;
    expectedCredentialDigest: string;
    expected: string | null;
  }>;
  fleet: Array<{
    name: string;
    note: string;
    trustedRoots: Record<string, string>;
    requirePostQuantum: boolean;
    credentials: Obj[];
    expected: string | null;
    index?: number;
  }>;
};

// ---------------------------------------------------------------------------
// The generator construction (flat.json `generator`)
// ---------------------------------------------------------------------------

const T0 = new Date('2026-11-10T00:00:00Z');
const CAL = 'https://calendar.example.com/team';
const SECONDS = 86400;

interface Party {
  did: string;
  key: crypto.KeyObject;
  signer: Signer;
}

/** The did:key of the Ed25519 seed SHA-256(UTF-8('vouch-delegation-chain-vector:' + name)). */
function party(name: string): Party {
  const seed = crypto.createHash('sha256').update(`vouch-delegation-chain-vector:${name}`, 'utf8').digest();
  const pkcs8 = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
  const key = crypto.createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
  const jwk = key.export({ format: 'jwk' }) as { x: string };
  const did = `did:key:${encodeEd25519Public(new Uint8Array(Buffer.from(jwk.x, 'base64url')))}`;
  return { did, key, signer: new Signer({ privateKey: key.export({ format: 'jwk' }) as never, did }) };
}

function grantIntent(delegatee: string): Obj {
  return { action: 'read', target: 'calendar', resource: CAL, delegatee };
}

function leafIntent(): Obj {
  return { action: 'read', target: 'calendar', resource: CAL };
}

/** A credential as signers build it, valid from T0, its proof created at T0. */
function build(p: Party, intent: Obj, cid: string, opts: { chain?: Obj[]; digest?: string } = {}): Obj {
  const cred = buildVouchCredential({
    issuerDid: p.did,
    intent: intent as never,
    validSeconds: SECONDS,
    delegationChain: opts.chain as never,
    credentialId: cid,
    validFrom: T0,
    parentGrantDigest: opts.digest,
  }) as unknown as Obj;
  cred.proof = buildProof(cred, { privateKey: p.key, verificationMethod: signerVerificationMethod(p.did), created: T0 });
  return cred;
}

/**
 * Sign under a grant chain through this SDK's Signer (its checks, its links
 * or digest, its window clamp), then make the proof again with `created` at
 * T0: the proof is deterministic, so only `created` changes.
 */
async function issueUnder(p: Party, intent: Obj, cid: string, grants: Obj[]): Promise<Obj> {
  const signed = (await p.signer.sign({
    intent: intent as never,
    credentialId: cid,
    validFrom: T0,
    validSeconds: SECONDS,
    parentCredential: grants as never,
  })) as unknown as Obj;
  expect(signed.validFrom).toBe('2026-11-10T00:00:00Z');
  const { proof: _proof, ...unsigned } = signed;
  return p.signer.attachProof(unsigned, { created: T0 });
}

/** The older nested form: the parent's own embedded chain, then a link to the parent. */
function nestedChain(holder: Party, parent: Obj, intent: Obj): Obj[] {
  const subject = parent.credentialSubject as Obj;
  const above = (subject.delegationChain as Obj[] | undefined) ?? [];
  const proof = parent.proof as Obj;
  return [
    ...above,
    {
      issuer: parent.issuer,
      subject: holder.did,
      intent,
      validFrom: parent.validFrom,
      validUntil: parent.validUntil,
      parentProofValue: (proof.proofValue as string).slice(0, 64),
      parentCredential: parent,
    },
  ];
}

const PEOPLE = new Map<string, Party>();
function gen(j: number): Party {
  const name = `gen-${j}`;
  let p = PEOPLE.get(name);
  if (!p) {
    p = party(name);
    PEOPLE.set(name, p);
  }
  return p;
}

/** The n-link construction of the `generator` entry. Identity j is gen-j; gen-0 is the root. */
async function generated(form: 'flat' | 'nested', n: number): Promise<Obj> {
  const people = Array.from({ length: n + 1 }, (_, j) => gen(j));
  const prefix = form === 'flat' ? '9' : 'a';
  const cid = (j: number) =>
    `urn:uuid:00000000-0000-4000-${prefix}${String(n).padStart(3, '0')}-${String(j).padStart(12, '0')}`;
  const grants: Obj[] = [];
  for (let j = 1; j <= n; j++) {
    const intent = grantIntent(people[j].did);
    let grant: Obj;
    if (j === 1) {
      grant = build(people[0], intent, cid(1));
    } else if (form === 'flat') {
      grant = await issueUnder(people[j - 1], intent, cid(j), grants);
      // The signer wrote a bare sub-grant naming its parent by digest.
      const subject = grant.credentialSubject as Obj;
      expect(subject.delegationChain).toBeUndefined();
      expect(subject.parentGrantDigest).toBe(grantDigest(grants[grants.length - 1]));
    } else {
      grant = build(people[j - 1], intent, cid(j), {
        chain: nestedChain(people[j - 1], grants[grants.length - 1], intent),
      });
    }
    grants.push(grant);
  }
  const leaf = leafIntent();
  if (form === 'flat') return issueUnder(people[n], leaf, cid(0), grants);
  return build(people[n], leaf, cid(0), { chain: nestedChain(people[n], grants[grants.length - 1], leaf) });
}

function linksOf(cred: Obj): Obj[] {
  return (cred.credentialSubject as Obj).delegationChain as Obj[];
}

// ---------------------------------------------------------------------------
// The vectors
// ---------------------------------------------------------------------------

describe('flat delegation-chain vectors', () => {
  test('layout', () => {
    expect(new Set(Object.keys(FLAT))).toEqual(
      new Set(['description', 'spec', 'version', 'generator', 'digests', 'cases', 'generated', 'fleet'])
    );
    // Long chains are described generatively; the concrete cases stay small.
    expect(fs.statSync(FILE).size).toBeLessThan(450 * 1024);
    expect(FLAT.digests.length).toBeGreaterThanOrEqual(4);
    expect(FLAT.cases.length).toBeGreaterThanOrEqual(32);
    expect(FLAT.generated.length).toBeGreaterThanOrEqual(3);
    expect(FLAT.fleet.length).toBeGreaterThanOrEqual(11);
  });

  test('the binding field and fleet binding cases are listed', () => {
    const names = (section: Array<{ name: string }>) => new Set(section.map((c) => c.name));
    const cases = names(FLAT.cases);
    for (const name of [
      'top_level_sub_grant_alone',
      'top_level_digest_null',
      'top_level_digest_number',
      'top_level_digest_and_chain',
    ]) {
      expect(cases.has(name), name).toBe(true);
    }
    const fleet = names(FLAT.fleet);
    for (const name of [
      'fleet_nested_sub_grant_from_another_root',
      'fleet_nested_sub_grant_first',
      'fleet_leaf_embeds_another_chain',
      'fleet_digest_and_chain',
      'fleet_chain_not_a_list',
      'fleet_older_nested_two_hops',
    ]) {
      expect(fleet.has(name), name).toBe(true);
    }
  });

  describe('digests', () => {
    for (const c of FLAT.digests) {
      test(c.name, () => {
        expect(grantDigest(c.grant)).toBe(c.digest);
      });
    }
  });

  describe('cases', () => {
    for (const c of FLAT.cases) {
      test(`chain verdict: ${c.name}`, async () => {
        expect(
          await verifyDelegationChain(c.credential, { now: new Date(c.now), trustedRoot: c.trustedRoots })
        ).toBe(c.expected);
      });

      test(`full verifiers agree: ${c.name}`, async () => {
        const cred = c.credential;
        const leafKey = (cred.issuer as string).slice('did:key:'.length);
        const subject = cred.credentialSubject as Obj;
        // A sub-grant names its parent by digest and carries no chain: with
        // roots named, from a non-root, the full verifiers refuse it for
        // having no chain (the grant chain is checked apart).
        let roots = c.trustedRoots;
        const chain = subject.delegationChain;
        if (
          c.expected === null &&
          typeof subject.parentGrantDigest === 'string' &&
          !(Array.isArray(chain) && chain.length > 0) &&
          roots &&
          !roots.includes(cred.issuer as string)
        ) {
          const withRoots = await Verifier.verify(cred, leafKey, 30, {
            now: new Date(c.now),
            trustedRoot: roots,
            replayStore: false as const,
          });
          expect(withRoots.reason).toBe('delegation_chain_required');
          // With its issuer trusted, it verifies on its own.
          roots = [cred.issuer as string];
        }
        const opts = { now: new Date(c.now), trustedRoot: roots, replayStore: false as const };
        const explicit = await Verifier.verify(cred, leafKey, 30, opts);
        const resolved = await Verifier.verify(cred, undefined, 30, { ...opts, allowDidResolution: false });
        const instance = await new Verifier().checkVouchCredential(cred, { ...opts, allowDidResolution: false });
        for (const r of [explicit, resolved, instance]) {
          expect(r.valid, r.reason).toBe(c.expected === null);
          // The fixed code is the one of the shared answer, whatever words the verifier uses.
          expect(r.code, r.reason).toBe(codeFor(c.expected));
          if (c.expected === 'delegation_parent_mismatch' || c.expected === 'malformed_delegation') {
            expect(r.reason).toBe(c.expected);
          }
          // A valid credential's passport carries its own parentGrantDigest
          // (a sub-grant verified on its own), and nothing for anything else.
          if (r.valid) {
            const digest = (cred.credentialSubject as Obj).parentGrantDigest;
            expect(r.passport!.parentGrantDigest).toBe(typeof digest === 'string' ? digest : undefined);
          }
        }
        if (c.expected === 'malformed_delegation' && c.name.startsWith('top_level_')) {
          // The verified credential's own binding fields are part of its shape.
          expect(Verifier.checkStructureOnly(cred, { now: new Date(c.now) }).reason).toBe(c.expected);
        }
      });
    }

    const flatSizes = FLAT.cases
      .filter((c) => /^flat_\d+_links?$/.test(c.name))
      .map((c) => Number(c.name.split('_')[1]));
    test('the concrete flat cases are listed', () => {
      expect(flatSizes).toEqual([1, 2, 3, 5, 10, 20]);
    });
    for (const n of flatSizes) {
      test(`flat_${n}: this signer builds the case byte for byte`, async () => {
        const c = FLAT.cases.find((x) => x.name === `flat_${n}_link` || x.name === `flat_${n}_links`)!;
        const built = await generated('flat', n);
        expect(canonicalizeToString(built)).toBe(canonicalizeToString(c.credential));
      });
    }
  });

  describe('generated', () => {
    for (const c of FLAT.generated) {
      test(c.name, async () => {
        const leaf = await generated(c.form, c.links);
        const links = linksOf(leaf);
        expect(links).toHaveLength(c.links);
        expect(encodedSize(links)).toBe(c.expectedChainBytes);
        expect(grantDigest(leaf)).toBe(c.expectedCredentialDigest);
        expect(await verifyDelegationChain(leaf, { now: new Date(c.now), trustedRoot: c.trustedRoots })).toBe(
          c.expected
        );
      }, 120_000);
    }
  });

  describe('fleet', () => {
    for (const c of FLAT.fleet) {
      test(c.name, async () => {
        const expected = c.expected === null ? null : [c.index, c.expected];
        expect(presentedChainProblem(c.credentials)).toEqual(expected);
        const result = await verifyDelegatedChain(c.credentials, {
          trustedRoot: c.trustedRoots,
          replayStore: false,
          requirePostQuantum: c.requirePostQuantum,
        });
        expect(result.ok, result.reason).toBe(expected === null);
        if (expected !== null) expect(result.reason).toBe(`credential ${c.index}: ${c.expected}`);
        expect(result.code).toBe(codeFor(c.expected));
      });
    }
  });
});
