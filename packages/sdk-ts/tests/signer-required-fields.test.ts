/**
 * The TypeScript signer writes every field the specification marks as
 * required (the Vouch Protocol context, a DID subject, intent.action,
 * intent.target and proof.created) on an action, a grant, a delegated action
 * and a post-quantum credential, and it never issues one without a resource.
 * A depth budget refusal is verifier_budget_exceeded.
 */


import { Signer, buildVouchCredential, encodeEd25519Public, verify } from '../src';
import { generateMLDSAKeyPair } from '../src/data-integrity-hybrid';
import { newEd25519KeyPair } from '../src/ed25519-key';

type Obj = Record<string, unknown>;

const VOUCH_CONTEXT = 'https://vouch-protocol.com/contexts/v1';
const INTENT = { action: 'read', target: 'api.example', resource: 'https://api.example/x' };

function party(): { did: string; signer: Signer } {
  const { privateKey } = newEd25519KeyPair();
  const jwk = privateKey.export({ format: 'jwk' }) as { x: string };
  const did = `did:key:${encodeEd25519Public(new Uint8Array(Buffer.from(jwk.x, 'base64url')))}`;
  return { did, signer: new Signer({ mldsaKey: generateMLDSAKeyPair(), privateKey: jwk as never, did }) };
}

function proofs(cred: Obj): Obj[] {
  return Array.isArray(cred.proof) ? (cred.proof as Obj[]) : [cred.proof as Obj];
}

function expectRequiredFields(cred: Obj, grant: boolean): void {
  expect(cred['@context']).toContain(VOUCH_CONTEXT);
  const subject = cred.credentialSubject as Obj;
  expect(typeof subject.id === 'string' && /^did:[a-z0-9]+:.+/.test(subject.id)).toBe(true);
  const intent = subject.intent as Obj;
  expect(typeof intent.action === 'string' && intent.action.length > 0).toBe(true);
  expect(typeof intent.resource === 'string' && intent.resource.length > 0).toBe(true);
  if (!grant) expect(typeof intent.target === 'string' && intent.target.length > 0).toBe(true);
  for (const proof of proofs(cred)) {
    expect(typeof proof.created === 'string' && proof.created.length > 0).toBe(true);
  }
}

describe('every credential the TypeScript signer writes', () => {
  it('carries every required field and verifies', async () => {
    const root = party();
    const agent = party();
    const action = (await root.signer.sign({ intent: INTENT })) as unknown as Obj;
    const grant = (await root.signer.sign({ intent: { ...INTENT, delegatee: agent.did } as never })) as unknown as Obj;
    const delegated = (await agent.signer.sign({ intent: INTENT, parentCredential: grant as never })) as unknown as Obj;
    const hybrid = (await root.signer.signPostQuantum({ intent: INTENT })) as unknown as Obj;
    for (const [cred, isGrant] of [
      [action, false],
      [grant, true],
      [delegated, false],
      [hybrid, false],
    ] as Array<[Obj, boolean]>) {
      expectRequiredFields(cred, isGrant);
    }
    const opts = { trustedRoot: [root.did], replayStore: false as const };
    expect((await verify(action, undefined, opts)).valid).toBe(true);
    expect((await verify(delegated, undefined, opts)).valid).toBe(true);
    const ml = root.signer.publicKeyMLDSA();
    expect((await verify(hybrid, undefined, { ...opts, mldsaPublicKey: ml })).valid).toBe(true);
  });

  it.each([['missing'], [''], [null], [5], [['https://api.example/x']]])(
    'is never issued without a resource (%j)',
    async (resource) => {
      const root = party();
      const agent = party();
      const intent: Obj = { action: 'read', target: 'api.example' };
      if (resource !== 'missing') intent.resource = resource;
      await expect(root.signer.sign({ intent: intent as never })).rejects.toThrow(/resource/);
      await expect(root.signer.signPostQuantum({ intent: intent as never })).rejects.toThrow(/resource/);
      await expect(root.signer.sign({ intent: { ...intent, delegatee: agent.did } as never })).rejects.toThrow(
        /resource/
      );
      const grant = await root.signer.sign({ intent: { ...INTENT, delegatee: agent.did } as never });
      await expect(agent.signer.sign({ intent: intent as never, parentCredential: grant })).rejects.toThrow(/resource/);
    }
  );
});

describe('an intent the signer refuses', () => {
  const R = 'https://api.example/x';
  const bad: Array<[string, Obj]> = [
    ['an empty action list', { action: [], target: 't', resource: R }],
    ['an empty string in the action list', { action: ['read', ''], target: 't', resource: R }],
    ['an empty target list', { action: 'read', target: [], resource: R }],
    ['an empty string in the target list', { action: 'read', target: ['t', ''], resource: R }],
    ['a delegatee that is not a DID', { action: 'read', resource: R, delegatee: 'agent-1' }],
    ['a delegatee DID with no id', { action: 'read', resource: R, delegatee: 'did:key:' }],
    ['a delegatee DID with no method', { action: 'read', resource: R, delegatee: 'did::abc' }],
  ];

  it.each(bad)('is refused with %s', async (_label, intent) => {
    const root = party();
    expect(() => buildVouchCredential({ issuerDid: root.did, intent: intent as never })).toThrow(/intent\./);
    await expect(root.signer.sign({ intent: intent as never })).rejects.toThrow(/intent\./);
    await expect(root.signer.signPostQuantum({ intent: intent as never })).rejects.toThrow(/intent\./);
  });

  it('lets a grant leave its target out, and a list of actions through', () => {
    const agent = party();
    const helper = party();
    expect(() =>
      buildVouchCredential({ issuerDid: agent.did, intent: { action: ['read', 'list'], resource: R, delegatee: helper.did } as never })
    ).not.toThrow();
    expect(() =>
      buildVouchCredential({ issuerDid: agent.did, intent: { action: 'read', resource: R } as never })
    ).toThrow(/intent\.target/);
  });
});

describe('a grant checked on its own', () => {
  it('verifies without a target only when the caller says it is a grant', async () => {
    const root = party();
    const agent = party();
    const grant = await root.signer.sign({
      intent: { action: 'read', resource: INTENT.resource, delegatee: agent.did } as never,
    });
    const opts = { trustedRoot: [root.did], replayStore: false as const };
    const asLeaf = await verify(grant, undefined, opts);
    expect(asLeaf.valid).toBe(false);
    expect(asLeaf.reason).toMatch(/intent\.target is missing/);
    expect((await verify(grant, undefined, { ...opts, asGrant: true })).valid).toBe(true);
    // A credential with no delegatee still needs its target as a grant.
    const action = (await root.signer.sign({ intent: INTENT })) as unknown as Obj;
    const subject = action.credentialSubject as Obj;
    delete (subject.intent as Obj).target;
    expect((await verify(action, undefined, { ...opts, asGrant: true })).valid).toBe(false);
  });
});

describe('a verifier budget refusal', () => {
  async function deep() {
    const root = party();
    const a = party();
    const b = party();
    const g1 = await root.signer.sign({ intent: { ...INTENT, delegatee: a.did } as never });
    const g2 = await a.signer.sign({ intent: { ...INTENT, delegatee: b.did } as never, parentCredential: g1 });
    const leaf = await b.signer.sign({ intent: INTENT, parentCredential: [g1, g2] });
    return verify(leaf, undefined, { trustedRoot: [root.did], replayStore: false, maxDepth: 1 });
  }

  it('is verifier_budget_exceeded', async () => {
    const r = await deep();
    expect([r.valid, r.reason]).toEqual([false, 'verifier_budget_exceeded']);
  });

  it('names the limit reached', async () => {
    expect((await deep()).limit).toBe('depth');
  });
});
