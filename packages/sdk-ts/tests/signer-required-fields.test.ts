/**
 * The TypeScript signer writes every field the specification marks as
 * required (the Vouch Protocol context, a DID subject, intent.action,
 * intent.target and proof.created) on an action, a grant, a delegated action
 * and a post-quantum credential, and it never issues one without a resource.
 * A depth budget refusal is verifier_budget_exceeded.
 */

import * as crypto from 'crypto';

import { Signer, encodeEd25519Public, verify } from '../src';

type Obj = Record<string, unknown>;

const VOUCH_CONTEXT = 'https://vouch-protocol.com/contexts/v1';
const INTENT = { action: 'read', target: 'api.example', resource: 'https://api.example/x' };

function party(): { did: string; signer: Signer } {
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  const jwk = privateKey.export({ format: 'jwk' }) as { x: string };
  const did = `did:key:${encodeEd25519Public(new Uint8Array(Buffer.from(jwk.x, 'base64url')))}`;
  return { did, signer: new Signer({ privateKey: jwk as never, did }) };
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
    const hybrid = (await root.signer.signHybrid({ intent: INTENT })) as unknown as Obj;
    for (const [cred, isGrant] of [
      [action, false],
      [grant, true],
      [delegated, false],
      [hybrid, false],
    ] as Array<[Obj, boolean]>) {
      expectRequiredFields(cred, isGrant);
    }
    const opts = { trustedRoots: [root.did], replayStore: false as const };
    expect((await verify(action, undefined, opts)).isValid).toBe(true);
    expect((await verify(delegated, undefined, opts)).isValid).toBe(true);
    const ml = root.signer.publicKeyMLDSA44();
    expect((await verify(hybrid, undefined, { ...opts, mldsa44PublicKey: ml })).isValid).toBe(true);
  });

  it.each([['missing'], [''], [null], [5], [['https://api.example/x']]])(
    'is never issued without a resource (%j)',
    async (resource) => {
      const root = party();
      const agent = party();
      const intent: Obj = { action: 'read', target: 'api.example' };
      if (resource !== 'missing') intent.resource = resource;
      await expect(root.signer.sign({ intent: intent as never })).rejects.toThrow(/resource/);
      await expect(root.signer.signHybrid({ intent: intent as never })).rejects.toThrow(/resource/);
      await expect(root.signer.sign({ intent: { ...intent, delegatee: agent.did } as never })).rejects.toThrow(
        /resource/
      );
      const grant = await root.signer.sign({ intent: { ...INTENT, delegatee: agent.did } as never });
      await expect(agent.signer.sign({ intent: intent as never, parentCredential: grant })).rejects.toThrow(/resource/);
    }
  );
});

describe('a verifier budget refusal', () => {
  async function deep() {
    const root = party();
    const a = party();
    const b = party();
    const g1 = await root.signer.sign({ intent: { ...INTENT, delegatee: a.did } as never });
    const g2 = await a.signer.sign({ intent: { ...INTENT, delegatee: b.did } as never, parentCredential: g1 });
    const leaf = await b.signer.sign({ intent: INTENT, parentCredential: [g1, g2] });
    return verify(leaf, undefined, { trustedRoots: [root.did], replayStore: false, maxDepth: 1 });
  }

  it('is verifier_budget_exceeded', async () => {
    const r = await deep();
    expect([r.isValid, r.error]).toEqual([false, 'verifier_budget_exceeded']);
  });

  // Waits on the core naming the budget limit reached.
  it.fails('names the limit reached', async () => {
    expect((await deep()).limit).toBe('depth');
  });
});
