/**
 * Grant chain rules at every edge: the verified credential's own binding
 * fields, fleet chains that carry embedded chains, what the signer checks
 * before it signs under a grant chain, and the Python-exact quoting of the
 * refusal texts. Mirrors tests/test_grant_chain_rules.py (the Python
 * reference); the command line and MCP parts there have no TypeScript
 * counterpart, so the passport field and the note constant stand in.
 *
 * Adversarial by default: sub-grants spliced in from another root, older
 * nested sub-grants presented where a root grant belongs, actions that embed
 * another chain, binding fields of the wrong type, intermediate grants broader
 * than the grant above them, lying embedded links, non-objects in a fleet
 * chain, and shared objects.
 */


import {
  GrantDigestError,
  PARENT_NOT_PLAIN_JSON,
  SUB_GRANT_NOTE,
  Signer,
  Verifier,
  bindingFieldsProblem,
  buildVouchCredential,
  chainLinks,
  checkGrantChain,
  encodeEd25519Public,
  grantChain,
  grantDigest,
  helpFor,
  presentedChainProblem,
  verify,
  verifyDelegatedChain,
  verifyDelegationChain,
} from '../src';
import type { VouchCredential } from '../src';
import { PyFloat, pyDeepCopy, pyEqual, pyPrefix, pyRepr, pyReprStr } from '../src/pycompat';
import { generateMLDSAKeyPair } from '../src/data-integrity-hybrid';
import { newEd25519KeyPair } from '../src/ed25519-key';

type Obj = Record<string, unknown>;

const CAL = 'https://calendar.example.com/team';
const MISMATCH = 'delegation_parent_mismatch';
const MALFORMED = 'malformed_delegation';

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

function gi(delegatee: string, extra: Obj = {}): Obj {
  return { action: 'read', target: 'calendar', resource: CAL, ...extra, delegatee };
}

function ci(extra: Obj = {}): Obj {
  return { action: 'read', target: 'calendar', resource: CAL, ...extra };
}

function deep<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function subjectOf(cred: unknown): Obj {
  return (cred as Obj).credentialSubject as Obj;
}

async function sign(p: Party, intent: Obj, opts: Obj = {}): Promise<VouchCredential> {
  return p.signer.sign({ intent: intent as never, ...opts });
}

/**
 * A credential signed by hand with the credentialSubject fields given,
 * bypassing every check the signer makes (what a careless or hostile signer
 * could mint).
 */
async function raw(p: Party, intent: Obj, subject: Obj = {}, validSeconds = 3600): Promise<Obj> {
  const cred = buildVouchCredential({ issuerDid: p.did, intent: intent as never, validSeconds }) as unknown as Obj;
  Object.assign(cred.credentialSubject as Obj, subject);
  return p.signer.attachProof(cred);
}

/** `cred` with its proof replaced by a fresh one from `p`. */
async function resign(p: Party, cred: Obj): Promise<Obj> {
  const { proof: _proof, ...unsigned } = cred;
  return p.signer.attachProof(unsigned);
}

/** A link in the exact shape the signer builds, for hand-built chains. */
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

/** One link per grant, built by hand: no signer check, no copying. */
function plainLinks(grants: Obj[], intent: Obj): Obj[] {
  return grants.map((grant, j) => {
    const step = j + 1 < grants.length ? (subjectOf(grants[j + 1]).intent as Obj) : intent;
    return link(grant, (subjectOf(grant).intent as Obj).delegatee as string, step);
  });
}

/**
 * An older nested sub-grant by `p` that embeds the chain above it. It is made
 * after its parent, so its window is shorter to stay inside it.
 */
async function nested(p: Party, parent: Obj, intent: Obj, validSeconds = 1800): Promise<Obj> {
  return raw(p, intent, { delegationChain: nestedChain(p, parent, intent) }, validSeconds);
}

function roots(...ps: Party[]): Record<string, string> {
  return Object.fromEntries(ps.map((p) => [p.did, p.multikey]));
}

async function fleet(creds: Iterable<unknown>, trusted: Record<string, string>) {
  return verifyDelegatedChain(creds as Iterable<Obj>, {
    trustedRoot: trusted,
    allowDidResolution: false,
    replayStore: false,
  });
}

/** The reason each verifier gives (null when it accepts). */
async function everyPath(cred: unknown, holder: Party, trusted: string[]): Promise<Record<string, string | null>> {
  const c = cred as Obj;
  const opts = { trustedRoot: trusted, replayStore: false as const };
  const out: Record<string, string | null> = {};
  out.verifyDelegationChain = await verifyDelegationChain(c, { trustedRoot: trusted });
  const explicit = await Verifier.verify(c, holder.multikey, 30, opts);
  out['Verifier.verify'] = explicit.valid ? null : explicit.reason ?? '?';
  const instance = await new Verifier().checkVouchCredential(c, { ...opts, allowDidResolution: false });
  out.checkVouchCredential = instance.valid ? null : instance.reason ?? '?';
  const module = await verify(c, undefined, opts);
  out.verify = module.valid ? null : module.reason ?? '?';
  const shape = Verifier.checkStructureOnly(c);
  out.checkStructureOnly = shape.valid ? null : shape.reason ?? '?';
  return out;
}

function values(reasons: Record<string, string | null>): Set<string | null> {
  return new Set(Object.values(reasons));
}

let p: Record<'root' | 'root2' | 'a' | 'b' | 'c' | 'x', Party>;
let g1: Obj;
let g2: Obj;
let g1b: Obj;
let g2b: Obj;

beforeEach(async () => {
  p = { root: party(), root2: party(), a: party(), b: party(), c: party(), x: party() };
  // root -> a -> b through the signer, and the same delegate under root2.
  g1 = (await sign(p.root, gi(p.a.did), { validSeconds: 3600 })) as unknown as Obj;
  g2 = (await sign(p.a, gi(p.b.did), { parentCredential: g1, validSeconds: 3600 })) as unknown as Obj;
  g1b = (await sign(p.root2, gi(p.a.did), { validSeconds: 3600 })) as unknown as Obj;
  g2b = (await sign(p.a, gi(p.b.did), { parentCredential: g1b, validSeconds: 3600 })) as unknown as Obj;
});

// ---------------------------------------------------------------------------
// The verified credential's own binding fields
// ---------------------------------------------------------------------------

describe("the verified credential's own binding fields", () => {
  for (const digest of ['wrong', null] as const) {
    test(`a credential with a chain and a digest is malformed everywhere (${digest ?? 'digest null'})`, async () => {
      const links = plainLinks([g1, g2], ci());
      const value = digest === 'wrong' ? grantDigest(g1b) : null;
      const cred = await raw(p.b, ci(), { delegationChain: links, parentGrantDigest: value }, 600);
      const reasons = await everyPath(cred, p.b, [p.root.did]);
      expect(values(reasons), JSON.stringify(reasons)).toEqual(new Set([MALFORMED]));
    });
  }

  const badFields: Array<[string, Obj]> = [
    ['digest_null', { parentGrantDigest: null }],
    ['digest_number', { parentGrantDigest: 5 }],
    ['digest_list', { parentGrantDigest: ['u'] }],
    ['digest_object', { parentGrantDigest: {} }],
    ['chain_null', { delegationChain: null }],
  ];
  for (const [name, fields] of badFields) {
    test(`a bare grant with a bad binding field is malformed everywhere (${name})`, async () => {
      const grant = await raw(p.a, gi(p.b.did), fields);
      const reasons = await everyPath(grant, p.a, [p.root.did]);
      expect(values(reasons), JSON.stringify(reasons)).toEqual(new Set([MALFORMED]));
    });
  }

  test('a sub-grant alone verifies and its passport names the parent', async () => {
    // With roots named, a digest is not a chain: from a non-root the full
    // verifiers refuse it like any credential without one (the grant chain
    // is checked apart). The chain check and the shape check pass it.
    const reasons = await everyPath(g2, p.a, [p.root.did]);
    expect(reasons.verifyDelegationChain).toBe(null);
    expect(reasons.checkStructureOnly).toBe(null);
    for (const name of ['Verifier.verify', 'checkVouchCredential', 'verify']) {
      expect((reasons as Record<string, unknown>)[name], name).toBe('delegation_chain_required');
    }
    const outcome = await Verifier.verify(g2, p.a.multikey, 30, { replayStore: false });
    expect(outcome.passport!.parentGrantDigest).toBe(grantDigest(g1));
    // Not a sub-grant: a root grant, and a credential with a chain.
    const rootPassport = (await Verifier.verify(g1, p.root.multikey, 30, { replayStore: false })).passport!;
    expect(rootPassport.parentGrantDigest).toBeUndefined();
    expect('parentGrantDigest' in rootPassport).toBe(false);
    const leaf = await sign(p.b, ci(), { parentCredential: grantChain(g1, g2) });
    const leafOutcome = await verify(leaf, undefined, { trustedRoot: [p.root.did], replayStore: false });
    expect(leafOutcome.valid, leafOutcome.reason).toBe(true);
    expect(leafOutcome.passport!.parentGrantDigest).toBeUndefined();
  });

  test('bindingFieldsProblem reads the subject alone', () => {
    expect(bindingFieldsProblem(undefined)).toBeNull();
    expect(bindingFieldsProblem('subject')).toBeNull();
    expect(bindingFieldsProblem([])).toBeNull();
    expect(bindingFieldsProblem({})).toBeNull();
    expect(bindingFieldsProblem({ parentGrantDigest: 'u' })).toBeNull();
    // An empty chain is no chain, so a digest with one is fine.
    expect(bindingFieldsProblem({ parentGrantDigest: 'u', delegationChain: [] })).toBeNull();
    // A member whose value is undefined is absent: JSON cannot carry it.
    expect(bindingFieldsProblem({ parentGrantDigest: undefined, delegationChain: undefined })).toBeNull();
    for (const bad of [null, 0, false, '', {}]) {
      expect(bindingFieldsProblem({ delegationChain: bad }), JSON.stringify(bad)).toBe(MALFORMED);
    }
    for (const bad of [null, 0, true, ['u'], {}]) {
      expect(bindingFieldsProblem({ parentGrantDigest: bad }), JSON.stringify(bad)).toBe(MALFORMED);
    }
    expect(bindingFieldsProblem({ parentGrantDigest: 'u', delegationChain: [{}] })).toBe(MALFORMED);
  });

  test('the sub-grant note reads the same in every language', () => {
    expect(SUB_GRANT_NOTE).toBe('This is a sub-grant: verify it with its grant chain.');
  });
});

// ---------------------------------------------------------------------------
// Fleet chains with embedded chains
// ---------------------------------------------------------------------------

describe('fleet chains with embedded chains', () => {
  test('a nested sub-grant from another root is refused', async () => {
    // a holds grants from two trusted roots. Its older nested sub-grant made
    // under root2's grant cannot follow root's grant.
    const nestedB = await nested(p.a, g1b, gi(p.b.did));
    const leaf = await sign(p.b, ci(), { validSeconds: 300 });
    const trusted = roots(p.root, p.root2);
    const result = await fleet([g1, nestedB, leaf], trusted);
    expect(result.reason).toBe('credential 1: delegation_parent_mismatch');
    expect(presentedChainProblem([g1, nestedB, leaf])).toEqual([1, MISMATCH]);
    // Presented under the grant it was made under, it is fine.
    const honest = await fleet([g1b, nestedB, leaf], trusted);
    expect(honest.ok, honest.reason).toBe(true);
  });

  test('a nested sub-grant as credential 0 is refused', async () => {
    const nestedB = await nested(p.a, g1, gi(p.b.did));
    const leaf = await sign(p.b, ci(), { validSeconds: 300 });
    expect((await fleet([nestedB, leaf], roots(p.root, p.a))).reason).toBe('credential 0: delegation_parent_mismatch');
    expect((await fleet([g2, leaf], roots(p.root, p.a))).reason).toBe('credential 0: delegation_parent_mismatch');
  });

  test('an action that embeds another chain is refused', async () => {
    const trusted = roots(p.root, p.root2);
    const elsewhere = await sign(p.b, ci(), { parentCredential: grantChain(g1b, g2b), validSeconds: 300 });
    expect((await fleet([g1, g2, elsewhere], trusted)).reason).toBe('credential 2: delegation_parent_mismatch');
    const here = await sign(p.b, ci(), { parentCredential: grantChain(g1, g2), validSeconds: 300 });
    const result = await fleet([g1, g2, here], trusted);
    expect(result.ok, result.reason).toBe(true);
  });

  const wrongShapes: Array<[string, (a: Party, b: Party) => Obj]> = [
    [
      'digest_and_chain',
      (a, b) => ({ parentGrantDigest: grantDigest(g1), delegationChain: nestedChain(a, g1, gi(b.did)) }),
    ],
    ['chain_null', () => ({ delegationChain: null })],
    ['chain_object', () => ({ delegationChain: {} })],
    ['digest_null', () => ({ parentGrantDigest: null })],
  ];
  for (const [name, fields] of wrongShapes) {
    test(`binding fields of the wrong shape are refused (${name})`, async () => {
      const sub = await raw(p.a, gi(p.b.did), fields(p.a, p.b));
      const leaf = await sign(p.b, ci(), { validSeconds: 300 });
      expect((await fleet([g1, sub, leaf], roots(p.root))).reason).toBe('credential 1: malformed_delegation');
    });
  }

  test('older nested chains and mixed chains are accepted', async () => {
    const g2n = await nested(p.a, g1, gi(p.b.did));
    const g3n = await nested(p.b, g2n, gi(p.c.did), 900);
    const leaf = await sign(p.c, ci(), { validSeconds: 300 });
    const trusted = roots(p.root);
    let result = await fleet([g1, g2n, g3n, leaf], trusted);
    expect(result.ok, result.reason).toBe(true);
    // A nested action at the end, then a flat sub-grant after a nested one.
    const nestedLeaf = await raw(p.c, ci(), { delegationChain: nestedChain(p.c, g3n, ci()) }, 300);
    result = await fleet([g1, g2n, g3n, nestedLeaf], trusted);
    expect(result.ok, result.reason).toBe(true);
    const g3 = (await sign(p.b, gi(p.c.did), { parentCredential: g2n, validSeconds: 900 })) as unknown as Obj;
    // Signed after g3, so its window starts inside g3's.
    const leafUnderG3 = await sign(p.c, ci(), { validSeconds: 300 });
    result = await fleet([g1, g2n, g3, leafUnderG3], trusted);
    expect(result.ok, result.reason).toBe(true);
    // The same nested sub-grant one place later does not follow on.
    expect((await fleet([g1, g2n, g2n, g3n, leaf], trusted)).reason).toBe(
      'credential 2: delegation_parent_mismatch'
    );
  });

  test('the last embedded link must carry the previous credential', async () => {
    const links = nestedChain(p.a, g1, gi(p.b.did));
    const noGrant = deep(links);
    delete noGrant[noGrant.length - 1].parentCredential;
    const notAnObject = deep(links);
    notAnObject[notAnObject.length - 1].parentCredential = JSON.stringify(g1);
    const notALink: unknown[] = deep(links);
    notALink[notALink.length - 1] = 'link';
    for (const embedded of [noGrant, notAnObject, notALink]) {
      const sub = { issuer: p.a.did, credentialSubject: { delegationChain: embedded } };
      expect(presentedChainProblem([g1, sub])).toEqual([1, MISMATCH]);
    }
    // A grant with no JCS form is malformed, wherever it sits.
    const bad = deep(links);
    const lastGrant = bad[bad.length - 1].parentCredential as Obj;
    ((lastGrant.credentialSubject as Obj).intent as Obj).x = NaN;
    const sub = { issuer: p.a.did, credentialSubject: { delegationChain: bad } };
    expect(presentedChainProblem([g1, sub])).toEqual([1, MALFORMED]);
    const nanRoot = { ...deep(g1), x: NaN };
    const named = { credentialSubject: { parentGrantDigest: grantDigest(g1) } };
    expect(presentedChainProblem([nanRoot, named])).toEqual([1, MALFORMED]);
    // A lone surrogate has no JCS form either.
    const surrogate = { ...deep(g1), x: '\udc80' };
    expect(presentedChainProblem([surrogate, named])).toEqual([1, MALFORMED]);
  });

  const notObjects: Array<[string, number, (creds: unknown[]) => unknown]> = [
    ['json_string', 0, (creds) => JSON.stringify(creds[0])],
    ['null', 1, () => null],
    ['undefined', 1, () => undefined],
    ['a_list', 1, (creds) => [creds[1]]],
    ['number', 2, () => 7],
    ['boolean', 2, () => true],
  ];
  for (const [name, position, value] of notObjects) {
    test(`a credential that is not a JSON object is refused by name (${name})`, async () => {
      const creds: unknown[] = [g1, g2, await sign(p.b, ci(), { validSeconds: 300 })];
      creds[position] = value(creds);
      const result = await fleet(creds, roots(p.root));
      expect(result.ok).toBe(false);
      expect(result.reason).toBe(`credential ${position} is not a JSON object`);
      expect(presentedChainProblem(creds)).toEqual([position, MALFORMED]);
    });
  }

  test('a non-object is refused before any binding rule', async () => {
    // Credential 1 breaks the binding rule, credential 2 is not an object:
    // the shape check runs over every credential first.
    const unbound = await raw(p.a, gi(p.b.did), { parentGrantDigest: grantDigest(g1b) });
    const result = await fleet([g1, unbound, null], roots(p.root));
    expect(result.reason).toBe('credential 2 is not a JSON object');
    expect(presentedChainProblem([g1, unbound, null])).toEqual([1, MISMATCH]);
  });

  test('any iterable works, a one-pass iterator included', async () => {
    const creds = [g1, g2, await sign(p.b, ci(), { validSeconds: 300 })];
    const lines = creds.map((c) => JSON.stringify(c));
    const trusted = roots(p.root);
    function* parsed(): Generator<Obj> {
      for (const line of lines) yield JSON.parse(line) as Obj;
    }
    for (const iterable of [parsed(), new Set(creds), creds.values(), Object.freeze([...creds])]) {
      const result = await fleet(iterable as Iterable<unknown>, trusted);
      expect(result.ok, result.reason).toBe(true);
    }
    expect((await fleet([][Symbol.iterator](), trusted)).reason).toBe('empty chain');
    expect((await fleet([], trusted)).reason).toBe('empty chain');
  });

  test('a fleet binding refusal looks up no key', async () => {
    // Any key lookup, by the fleet or by a verifier it calls, reads the
    // trusted roots: a map that throws on every read catches one.
    const noLookup = new Proxy(
      {},
      {
        get(_, name) {
          // Telling a map from a list reads the iterator, which looks up no key.
          if (typeof name === 'symbol') return undefined;
          throw new Error('a credential was verified or a key looked up');
        },
        has() {
          throw new Error('a credential was verified or a key looked up');
        },
        getOwnPropertyDescriptor() {
          throw new Error('a credential was verified or a key looked up');
        },
      }
    ) as Record<string, string>;
    const nestedB = await nested(p.a, g1b, gi(p.b.did));
    const leaf = await sign(p.b, ci());
    expect((await fleet([g1, nestedB, leaf], noLookup)).reason).toBe('credential 1: delegation_parent_mismatch');
    expect((await fleet([g1, null, leaf], noLookup)).reason).toBe('credential 1 is not a JSON object');
  });
});

// ---------------------------------------------------------------------------
// What the signer checks before it signs under a grant chain
// ---------------------------------------------------------------------------

const BROADER = 'Delegation refused: a grant in the grant chain is broader than the grant before it on ';

describe('what the signer checks before it signs under a grant chain', () => {
  test('an intermediate grant broader than the root is refused', async () => {
    const broad = await raw(p.a, gi(p.b.did, { action: ['read', 'write'] }), { parentGrantDigest: grantDigest(g1) });
    await expect(sign(p.b, ci({ action: 'write' }), { parentCredential: [g1, broad], validSeconds: 60 })).rejects.toThrow(
      new Error(BROADER + "'action'")
    );
    // The intent asked for is inside the broad grant but not inside the root:
    // still refused, for the same reason.
    await expect(sign(p.b, ci(), { parentCredential: [g1, broad], validSeconds: 60 })).rejects.toThrow(
      /broader than the grant before it on 'action'$/
    );
    expect(() => grantChain([g1], broad)).toThrow(/broader than the grant before it on 'action'$/);
  });

  test('an intermediate grant that outlives the root is refused', async () => {
    const short = (await sign(p.root, gi(p.a.did), { validSeconds: 120 })) as unknown as Obj;
    const long = await raw(p.a, gi(p.b.did), { parentGrantDigest: grantDigest(short) }, 7200);
    for (const intent of [ci(), gi(p.c.did)]) {
      await expect(sign(p.b, intent, { parentCredential: [short, long], validSeconds: 3600 })).rejects.toThrow(
        new Error(BROADER + "'time'")
      );
    }
    expect(() => grantChain(short, long)).toThrow(/on 'time'$/);
  });

  test('a single grant is checked against the new intent, not as a chain', async () => {
    // One grant has no grant before it: the signer's own non-expansion check
    // answers, with its own words.
    await expect(sign(p.a, ci({ action: 'write' }), { parentCredential: g1, validSeconds: 60 })).rejects.toThrow(
      /non-expansion rule/
    );
  });

  test('a chain built by the signer passes its own check', async () => {
    // Honest chains clamp every window to the grant above, so they nest.
    const g3 = await sign(p.b, gi(p.c.did), { parentCredential: grantChain(g1, g2) });
    const handoff = grantChain(grantChain(g1, g2), g3 as unknown as Obj);
    const leaf = await sign(p.c, ci(), { parentCredential: handoff, validSeconds: 86400 });
    expect(await verifyDelegationChain(leaf as unknown as Obj, { trustedRoot: [p.root.did] })).toBeNull();
  });

  const lies: Array<[string, string]> = [
    [
      'subject',
      'Delegation refused: grant 2 of the grant chain embeds a link whose subject is not the delegatee of grant 1',
    ],
    [
      'issuer',
      'Delegation refused: grant 2 of the grant chain embeds a link whose issuer is not the issuer of grant 1',
    ],
  ];
  for (const [field, message] of lies) {
    test(`a nested grant whose embedded link lies about its ${field} is refused`, async () => {
      const links = nestedChain(p.a, g1, gi(p.b.did));
      links[0][field] = p.x.did;
      const lying = await raw(p.a, gi(p.b.did), { delegationChain: links });
      await expect(sign(p.b, ci(), { parentCredential: lying, validSeconds: 60 })).rejects.toThrow(new Error(message));
      expect(() => checkGrantChain([g1, lying], ci())).toThrow(new Error(message));
    });
  }

  test('an embedded link that names its issuer by an issuer object is compared as Python compares', () => {
    // The copied link must carry the grant's issuer as the grant writes it
    // once read as a string; an issuer object in the link is not the string.
    const links = nestedChain(p.a, g1, gi(p.b.did));
    links[0].issuer = { id: p.root.did };
    const sub = { issuer: p.a.did, credentialSubject: { intent: gi(p.b.did), delegationChain: links }, proof: {} };
    expect(() => chainLinks([g1, sub], ci())).toThrow(
      new Error('Delegation refused: grant 2 of the grant chain embeds a link whose issuer is not the issuer of grant 1')
    );
  });

  test("links share nothing with the caller's grants", async () => {
    const handed = grantChain(g1, g2);
    const before = deep(handed);
    const cred = await sign(p.b, ci(), { parentCredential: handed, validSeconds: 60 });
    const links = subjectOf(cred).delegationChain as Obj[];
    expect(links[0].parentCredential).toEqual(handed[0]);
    expect(links[0].parentCredential).not.toBe(handed[0]);
    expect(links[0].intent).not.toBe(subjectOf(handed[1]).intent);
    (links[0].intent as Obj).action = 'write';
    ((subjectOf(links[1].parentCredential).intent as Obj) as Obj).action = 'write';
    expect(handed).toEqual(before);
    // Links copied from an older nested grant are copies too.
    const nestedB = await nested(p.a, g1, gi(p.b.did));
    const out = await sign(p.b, ci(), { parentCredential: nestedB, validSeconds: 60 });
    const copied = (subjectOf(out).delegationChain as Obj[])[0];
    const embedded = (subjectOf(nestedB).delegationChain as Obj[])[0];
    expect(copied).toEqual(embedded);
    expect(copied).not.toBe(embedded);
    expect(copied.parentCredential).not.toBe(embedded.parentCredential);
    // chainLinks itself returns copies.
    const direct = chainLinks([g1, g2], ci());
    expect(direct[0].parentCredential).toEqual(g1);
    expect(direct[0].parentCredential).not.toBe(g1);
    expect(direct[0].intent).not.toBe(subjectOf(g2).intent);
  });

  test('an issuer object is carried as its id', async () => {
    const grant = buildVouchCredential({
      issuerDid: p.root.did,
      intent: gi(p.a.did) as never,
      validSeconds: 3600,
    }) as unknown as Obj;
    grant.issuer = { id: p.root.did, name: 'Root' };
    const signed = await resign(p.root, grant);
    const cred = await sign(p.a, ci(), { parentCredential: signed, validSeconds: 60 });
    expect((subjectOf(cred).delegationChain as Obj[])[0].issuer).toBe(p.root.did);
    expect(await verifyDelegationChain(cred as unknown as Obj, { trustedRoot: [p.root.did] })).toBeNull();
  });

  for (const issuer of [42, { id: 5 }, { name: 'Root' }, ['did:key:z']]) {
    test(`an issuer that is not a DID string is refused (${JSON.stringify(issuer)})`, async () => {
      const grant = (await sign(p.root, gi(p.a.did), { validSeconds: 3600 })) as unknown as Obj;
      grant.issuer = issuer;
      await expect(
        sign(p.a, ci(), { parentCredential: await resign(p.root, grant), validSeconds: 60 })
      ).rejects.toThrow(
        new Error(
          'Delegation refused: grant 1 of the grant chain has an issuer that is not a string or an object with a string id'
        )
      );
    });
  }

  test('a delegatee that is not the next issuer is named, unless it is no plain DID', async () => {
    // g1 names a, but the grant after it is issued by b.
    const stray = await raw(p.b, gi(p.c.did), { parentGrantDigest: grantDigest(g1) });
    expect(() => checkGrantChain([g1, stray], ci())).toThrow(
      new Error(
        `Delegation refused: grant 1 of the grant chain names delegatee '${p.a.did}', ` +
          `but grant 2 is issued by '${p.b.did}'`
      )
    );
    // A person or a model reads this: only a plain DID is repeated.
    const quoted = { ...deep(g1), credentialSubject: { ...subjectOf(g1), intent: gi("did:web:it's") } };
    expect(() => checkGrantChain([quoted, stray], ci())).toThrow(
      new Error(
        `Delegation refused: grant 1 of the grant chain names delegatee a DID with unusual characters (not shown), ` +
          `but grant 2 is issued by '${p.b.did}'`
      )
    );
  });

  const digestErrors: Array<[string, unknown, string]> = [
    ['nan', NaN, 'RangeError'],
    ['infinity', Infinity, 'RangeError'],
    ['lone_surrogate', '\udc80', 'RangeError'],
    ['function', () => 'secret-value', 'TypeError'],
    ['symbol', Symbol('secret-value'), 'TypeError'],
  ];
  for (const [name, value, kind] of digestErrors) {
    test(`a digest error names the kind of error only (${name})`, () => {
      let caught: unknown;
      try {
        grantDigest({ x: value });
      } catch (e) {
        caught = e;
      }
      expect(caught).toBeInstanceOf(GrantDigestError);
      expect((caught as Error).message).toBe(`not plain JSON (${kind})`);
    });
  }
});

// ---------------------------------------------------------------------------
// Fleet chains: how the issuer is read, and a proof set under a pinned key
// ---------------------------------------------------------------------------

/** `cred` with its issuer replaced and its proof made again by `signer`. */
async function withIssuer(signer: Party, cred: unknown, issuer: unknown): Promise<Obj> {
  const copy = deep(cred) as Obj;
  copy.issuer = issuer;
  return resign(signer, copy);
}

describe('fleet chains: the issuer and the keys', () => {
  test('an issuer object is read as its id', async () => {
    const trusted = roots(p.root);
    // The root grant's issuer is an object: it is found in the trusted roots.
    const objectRoot = await withIssuer(p.root, g1, { id: p.root.did, name: 'Root' });
    const sub = await sign(p.a, gi(p.b.did), { parentCredential: objectRoot, validSeconds: 3000 });
    const leaf = await sign(p.b, ci(), { parentCredential: grantChain(objectRoot, sub), validSeconds: 60 });
    const result = await fleet([objectRoot, sub, leaf], trusted);
    expect(result.ok, result.reason).toBe(true);
    expect(result.rootDid).toBe(p.root.did);
    // An intermediate grant and a leaf with an issuer object.
    let mid = await raw(p.a, gi(p.b.did), { parentGrantDigest: grantDigest(g1) }, 3000);
    mid = await withIssuer(p.a, mid, { id: p.a.did });
    const midLeaf = await sign(p.b, ci(), { parentCredential: [g1, mid], validSeconds: 60 });
    const midResult = await fleet([g1, mid, midLeaf], trusted);
    expect(midResult.ok, midResult.reason).toBe(true);
    const plainLeaf = await withIssuer(p.b, await sign(p.b, ci(), { validSeconds: 60 }), { id: p.b.did });
    const plainResult = await fleet([g1, g2, plainLeaf], trusted);
    expect(plainResult.ok, plainResult.reason).toBe(true);
  });

  const otherShapes: Array<[string, unknown]> = [
    ['object_without_id', { name: 'B' }],
    ['object_with_number_id', { id: 5 }],
    ['object_with_empty_id', { id: '' }],
    ['empty_string', ''],
    ['number', 7],
    ['null', null],
    ['empty_list', []],
    ['list_of_objects', [{ id: 'did:key:z' }]],
    ['list_of_numbers', [5]],
    ['missing', undefined],
  ];
  for (const [name, issuer] of otherShapes) {
    test(`any other issuer shape is no issuer (${name})`, async () => {
      const leaf = (await sign(p.b, ci(), { validSeconds: 60 })) as unknown as Obj;
      if (issuer === undefined) delete leaf.issuer;
      else leaf.issuer = issuer;
      const result = await fleet([g1, g2, leaf], roots(p.root));
      expect(result.reason).toBe('credential 2 has no issuer');
    });
  }

  test('the first entry of an issuer list is the issuer', async () => {
    const listed = await withIssuer(p.root, g1, [p.root.did, 'did:web:other.example']);
    // The list's first entry is looked up as the root (the verifier itself
    // reads no issuer list, so the proof check fails).
    expect((await fleet([listed], roots(p.root))).reason).toBe('credential 0 failed verification');
    const other = await withIssuer(p.root, g1, ['did:web:other.example', p.root.did]);
    const refused = await fleet([other], roots(p.root));
    expect(refused.reason).toBe('root issuer did:web:other.example is not in trustedRoot');
    expect(helpFor(refused.reason)).toMatch(/not one of the trusted starting points/);
  });

  for (const name of ['constructor', '__proto__', 'toString', 'hasOwnProperty']) {
    test(`an inherited property name is not a trusted root (${name})`, async () => {
      const grant = (await sign(p.root, gi(p.a.did), { validSeconds: 600 })) as unknown as Obj;
      grant.issuer = name;
      expect((await fleet([grant], roots(p.root))).reason).toBe(`root issuer ${name} is not in trustedRoot`);
      grant.issuer = { id: name };
      expect((await fleet([grant], roots(p.root))).reason).toBe(`root issuer ${name} is not in trustedRoot`);
    });
  }

  test('a proof set from an issuer with a pinned key needs an ML-DSA-44 key', async () => {
    const trusted = roots(p.root, p.a);
    const pqRoot = (await p.root.signer.signPostQuantum({ intent: gi(p.a.did) as never })) as unknown as Obj;
    expect((await fleet([pqRoot], trusted)).reason).toBe('credential 0 needs an ML-DSA key');
    const pqSub = (await p.a.signer.signPostQuantum({
      intent: gi(p.b.did) as never,
      parentCredential: g1,
    })) as unknown as Obj;
    expect((await fleet([g1, pqSub], trusted)).reason).toBe('credential 1 needs an ML-DSA key');
    // An issuer resolved by its did:key (not pinned) has no ML-DSA-44 key
    // either, and its proof set simply fails.
    expect((await fleet([g1, pqSub], roots(p.root))).reason).toBe('credential 1 failed verification');
  });
});

// ---------------------------------------------------------------------------
// The grant chain helpers: grants that are not objects, malformed roots,
// copies, and parents with no JCS form
// ---------------------------------------------------------------------------

const NO_INTENT = 'Delegation refused: the parent grant carries no intent object';
const PLAIN_JSON = 'Delegation refused: the parent grant is not plain JSON, so it has no digest';

/** The error a call throws, synchronous or not. */
async function thrown(fn: () => unknown): Promise<Error> {
  try {
    await fn();
  } catch (e) {
    return e as Error;
  }
  throw new Error('nothing was thrown');
}

describe('the grant chain helpers', () => {
  const notObjects: Array<[string, unknown]> = [
    ['str', 'x'],
    ['null', null],
    ['undefined', undefined],
    ['int', 5],
    ['bool', true],
    ['list', ['nested']],
    ['bytes', new Uint8Array([1, 2])],
  ];
  for (const [name, bad] of notObjects) {
    test(`checkGrantChain and chainLinks refuse a grant that is not an object (${name})`, () => {
      for (const grants of [[bad], [g1, bad], [bad, g1]]) {
        const list = grants as Obj[];
        expect(() => checkGrantChain(list, ci())).toThrow(new Error(NO_INTENT));
        expect(() => chainLinks(list, ci())).toThrow(new Error(NO_INTENT));
      }
    });
  }

  test('checkGrantChain and chainLinks refuse a grant whose subject carries no intent', () => {
    const noIntent = deep(g2);
    delete subjectOf(noIntent).intent;
    const noSubject = { ...deep(g2), credentialSubject: 'subject' };
    for (const bad of [noIntent, noSubject]) {
      expect(() => checkGrantChain([g1, bad], ci())).toThrow(new Error(NO_INTENT));
      expect(() => chainLinks([g1, bad], ci())).toThrow(new Error(NO_INTENT));
    }
  });

  for (const dimension of ['rate', 'policy', 'action', 'resource', 'time']) {
    test(`a malformed first grant is named as malformed (${dimension})`, async () => {
      let first: Obj;
      if (dimension === 'rate') {
        first = await raw(p.root, gi(p.a.did, { rate: 'lots' }));
      } else if (dimension === 'policy') {
        first = await raw(p.root, gi(p.a.did, { policy: ['not', 'an', 'object'] }));
      } else if (dimension === 'action') {
        // The signer refuses this shape, so the action is changed after signing.
        const signed = deep(await sign(p.root, gi(p.a.did))) as unknown as Obj;
        (subjectOf(signed).intent as Obj).action = 7;
        first = await resign(p.root, signed);
      } else if (dimension === 'resource') {
        const signed = deep(await sign(p.root, gi(p.a.did))) as unknown as Obj;
        (subjectOf(signed).intent as Obj).resource = 7;
        first = await resign(p.root, signed);
      } else {
        const signed = deep(await sign(p.root, gi(p.a.did))) as unknown as Obj;
        signed.validUntil = 'soon';
        first = await resign(p.root, signed);
      }
      const second = await raw(p.a, gi(p.b.did), { parentGrantDigest: grantDigest(first) }, 600);
      const message = `Delegation refused: grant 1 of the grant chain has a malformed '${dimension}'`;
      expect(() => checkGrantChain([first, second], ci())).toThrow(new Error(message));
      for (const intent of [ci(), gi(p.c.did)]) {
        await expect(sign(p.b, intent, { parentCredential: [first, second], validSeconds: 60 })).rejects.toThrow(
          new Error(message)
        );
      }
    });
  }

  test('a malformed later grant is still broader', async () => {
    const second = await raw(p.a, gi(p.b.did, { rate: 'lots' }), { parentGrantDigest: grantDigest(g1) });
    expect(() => checkGrantChain([g1, second], ci())).toThrow(new Error(BROADER + "'rate'"));
  });

  test('grantChain returns copies', async () => {
    const before = deep([g1, g2]);
    const handoff = grantChain(g1, g2);
    expect(handoff).toEqual([g1, g2]);
    expect(handoff[0]).not.toBe(g1);
    expect(handoff[1]).not.toBe(g2);
    expect(handoff[1].credentialSubject).not.toBe(g2.credentialSubject);
    (subjectOf(handoff[0]).intent as Obj).action = 'write';
    (handoff[1].proof as Obj).proofValue = 'z';
    expect([g1, g2]).toEqual(before);
    // A chain passed in is copied too, and so is an older nested grant.
    const handed = grantChain(g1, g2);
    const sub = (await sign(p.b, gi(p.c.did), { parentCredential: handed, validSeconds: 600 })) as unknown as Obj;
    const longer = grantChain(handed, sub);
    expect(longer.slice(0, 2)).toEqual(handed);
    expect(longer[0]).not.toBe(handed[0]);
    expect(longer[2]).not.toBe(sub);
    const nestedB = await nested(p.a, g1, gi(p.b.did));
    const underNested = (await sign(p.b, gi(p.c.did), { parentCredential: nestedB })) as unknown as Obj;
    const out = grantChain(nestedB, underNested);
    const embedded = (subjectOf(nestedB).delegationChain as Obj[])[0].parentCredential;
    expect(out[0]).toEqual(embedded);
    expect(out[0]).not.toBe(embedded);
    expect(out[1]).not.toBe(nestedB);
  });

  test('presentedChainProblem takes any iterable', async () => {
    const leaf = await sign(p.b, ci(), { parentCredential: grantChain(g1, g2) });
    const creds: unknown[] = [g1, g2, leaf];
    function* each(items: unknown[]): Generator<unknown> {
      yield* items;
    }
    expect(presentedChainProblem(each(creds))).toBeNull();
    expect(presentedChainProblem(creds.values())).toBeNull();
    expect(presentedChainProblem(new Set(creds))).toBeNull();
    expect(presentedChainProblem(Object.freeze([...creds]))).toBeNull();
    const nestedB = await nested(p.a, g1b, gi(p.b.did));
    expect(presentedChainProblem(each([g1, nestedB, leaf]))).toEqual([1, MISMATCH]);
    expect(presentedChainProblem(each([g1, 'x']))).toEqual([1, MALFORMED]);
  });

  /**
   * A signed grant that then had a value with no JCS form written into it: it
   * has no digest (a signer handed it as JSON text could get one).
   */
  async function unplainGrant(
    signer: Party,
    intent: Obj,
    subject: Obj,
    value: unknown,
    validSeconds = 3600
  ): Promise<Obj> {
    const grant = await raw(signer, intent, subject, validSeconds);
    (subjectOf(grant).intent as Obj).note = value;
    return grant;
  }

  const unplain: Array<[string, unknown]> = [
    ['nan', NaN],
    ['infinity', -Infinity],
    ['lone_surrogate', '\ud800'],
  ];
  for (const [name, value] of unplain) {
    test(`a sub-grant under a parent with no JCS form is refused (${name})`, async () => {
      expect(PARENT_NOT_PLAIN_JSON).toBe(PLAIN_JSON);
      const badRoot = await unplainGrant(p.root, gi(p.a.did), {}, value);
      const e = await thrown(() => sign(p.a, gi(p.b.did), { parentCredential: badRoot, validSeconds: 60 }));
      expect(e.message).toBe(PLAIN_JSON);
      expect(e).not.toBeInstanceOf(GrantDigestError);
      expect(e.cause).toBeUndefined();
      // The direct parent of a grant chain.
      // Made after g1, so its window is shorter to stay inside g1's.
      const badMid = await unplainGrant(p.a, gi(p.b.did), { parentGrantDigest: grantDigest(g1) }, value, 1800);
      await expect(
        sign(p.b, gi(p.c.did), { parentCredential: [g1, badMid], validSeconds: 60 })
      ).rejects.toThrow(new Error(PLAIN_JSON));
      // The post-quantum signer refuses it the same way.
      await expect(
        p.a.signer.signPostQuantum({ intent: gi(p.b.did) as never, parentCredential: badRoot })
      ).rejects.toThrow(new Error(PLAIN_JSON));
    });
  }
});

// ---------------------------------------------------------------------------
// Python-exact helpers: repr quoting, ==, deepcopy and code point cuts
// ---------------------------------------------------------------------------

describe('Python-exact helpers', () => {
  // Expected values computed with CPython's repr().
  const strings: Array<[string, string]> = [
    ['did:web:a', "'did:web:a'"],
    ["it's", '"it\'s"'],
    ['say "hi"', '\'say "hi"\''],
    ['a\'b"c', '\'a\\\'b"c\''],
    ['a\\b\n\u0001', "'a\\\\b\\n\\x01'"],
    ['\t\r\u007f', "'\\t\\r\\x7f'"],
    ['café', "'café'"],
    [' nb', "'\\xa0nb'"],
    ['­', "'\\xad'"],
    ['\u0085', "'\\x85'"],
    ['​', "'\\u200b'"],
    [' ', "'\\u2028'"],
    ['　', "'\\u3000'"],
    ['', "'\\ue000'"],
    ['͸', "'\\u0378'"],
    ['😀', "'😀'"],
    ['󠀁', "'\\U000e0001'"],
    ['􏿿', "'\\U0010ffff'"],
    ['\ud800', "'\\ud800'"],
    ['\udc80x', "'\\udc80x'"],
    ['tab\there', "'tab\\there'"],
    ['', "''"],
    // Assigned after Unicode 15.0.0: Python 3.12 (the table every port
    // carries) still escapes them, whatever this runtime's Unicode version.
    ['⿼', "'\\u2ffc'"],
    ['㇯', "'\\u31ef'"],
    ['\u{2ebf0}', "'\\U0002ebf0'"],
    ['᭎', "'\\u1b4e'"],
    ['\u{1fbcb}', "'\\U0001fbcb'"],
    ['一', "'一'"],
  ];
  for (const [input, expected] of strings) {
    test(`pyReprStr(${JSON.stringify(input)})`, () => {
      expect(pyReprStr(input)).toBe(expected);
      expect(pyRepr(input)).toBe(expected);
    });
  }

  test('pyRepr of other JSON values', () => {
    const cases: Array<[unknown, string]> = [
      [null, 'None'],
      [undefined, 'None'],
      [true, 'True'],
      [false, 'False'],
      [0, '0'],
      [-5, '-5'],
      [BigInt('12345678901234567890'), '12345678901234567890'],
      [1.5, '1.5'],
      [1e-7, '1e-07'],
      [new PyFloat(1e16), '1e+16'],
      [new PyFloat(1e15), '1000000000000000.0'],
      [0.0001, '0.0001'],
      [new PyFloat(-0), '-0.0'],
      [new PyFloat(123), '123.0'],
      [NaN, 'nan'],
      [Infinity, 'inf'],
      [-Infinity, '-inf'],
      [['x', 1, null], "['x', 1, None]"],
      [{ a: [1, 'b'], c: { d: false } }, "{'a': [1, 'b'], 'c': {'d': False}}"],
    ];
    for (const [value, expected] of cases) expect(pyRepr(value), String(value)).toBe(expected);
  });

  test('pyEqual is Python ==', () => {
    expect(pyEqual(undefined, null)).toBe(true);
    expect(pyEqual(1, true)).toBe(true);
    expect(pyEqual(1, new PyFloat(1))).toBe(true);
    expect(pyEqual(BigInt(2) ** BigInt(60), 2 ** 60)).toBe(true);
    expect(pyEqual(NaN, NaN)).toBe(false);
    expect(pyEqual('1', 1)).toBe(false);
    expect(pyEqual(null, 0)).toBe(false);
    expect(pyEqual([1, { a: 'b' }], [1, { a: 'b' }])).toBe(true);
    expect(pyEqual({ a: 1, b: undefined }, { a: 1 })).toBe(true);
    expect(pyEqual({ a: 1 }, { a: 1, b: 2 })).toBe(false);
    expect(pyEqual([1], { 0: 1 })).toBe(false);
  });

  test('pyDeepCopy shares no list or object', () => {
    const shared = { k: [1, { deep: true }] };
    const value = { a: shared, b: shared, list: [shared], n: 5, s: 's' };
    const copy = pyDeepCopy(value);
    expect(copy).toEqual(value);
    expect(copy.a).not.toBe(shared);
    expect(copy.a.k).not.toBe(shared.k);
    // An object reached twice is copied once, as deepcopy's memo does.
    expect(copy.b).toBe(copy.a);
    expect(copy.list[0]).toBe(copy.a);
    // A cycle is copied, not followed for ever.
    const cyclic: Obj = { name: 'loop' };
    cyclic.self = cyclic;
    const copied = pyDeepCopy(cyclic);
    expect(copied.self).toBe(copied);
    expect(copied).not.toBe(cyclic);
    // A member named __proto__ stays a member.
    const proto = JSON.parse('{"__proto__": {"x": 1}}') as Obj;
    const protoCopy = pyDeepCopy(proto);
    expect(Object.keys(protoCopy)).toEqual(['__proto__']);
    expect(Object.getPrototypeOf(protoCopy)).toBe(Object.prototype);
  });

  test('pyPrefix counts code points, as Python slices str', () => {
    expect(pyPrefix('abc', 2)).toBe('ab');
    expect(pyPrefix('abc', 64)).toBe('abc');
    expect(pyPrefix('\u{1F600}'.repeat(70), 64)).toBe('\u{1F600}'.repeat(64));
    expect(pyPrefix('a\u{1F600}b', 2)).toBe('a\u{1F600}');
    // A lone surrogate is one character.
    expect(pyPrefix('\ud800\u{1F600}x', 2)).toBe('\ud800\u{1F600}');
  });

  test('a link binds the first 64 code points of the proof value', () => {
    const astral = '\u{1F600}'.repeat(70);
    const grant = {
      issuer: 'did:web:root.example',
      validFrom: '2026-11-10T00:00:00Z',
      validUntil: '2026-11-11T00:00:00Z',
      credentialSubject: { intent: gi('did:web:a.example') },
      proof: { cryptosuite: 'eddsa-jcs-2022', proofValue: astral },
    };
    const [only] = chainLinks([grant], ci());
    expect(only.parentProofValue).toBe('\u{1F600}'.repeat(64));
    expect((only.parentProofValue as string).length).toBe(128);
    // A proof set binds its eddsa-jcs-2022 member, cut the same way.
    const set = { ...grant, proof: [{ cryptosuite: 'mldsa44-jcs-2024', proofValue: 'z' }, grant.proof] };
    expect(chainLinks([set], ci())[0].parentProofValue).toBe('\u{1F600}'.repeat(64));
  });

  test('a proof set without an eddsa-jcs-2022 member binds the first string proof value', () => {
    for (const first of [5, 1.5, true, ['x'], { v: 'x' }, '']) {
      const grant = {
        issuer: 'did:web:root.example',
        validFrom: '2026-11-10T00:00:00Z',
        validUntil: '2026-11-11T00:00:00Z',
        credentialSubject: { intent: gi('did:web:a.example') },
        proof: [
          { cryptosuite: 'other-a', proofValue: first },
          { cryptosuite: 'other-b', proofValue: 'second' },
        ],
      };
      expect(chainLinks([grant], ci())[0].parentProofValue).toBe('second');
    }
  });
});
