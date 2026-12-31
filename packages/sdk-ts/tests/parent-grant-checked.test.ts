/**
 * Signing under a grant checks the signature of every grant above, with the
 * keys at hand. Nothing is fetched, and what could not be checked is said once.
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

import { Signer, checkParentGrants, delegationLinks, generateIdentity, grantChain, knownGrantKeys } from '../src';
import { generateMLDSAKeyPair } from '../src/data-integrity-hybrid';

const REFUSED = "Delegation refused: the parent grant's signature does not verify";
const COMPANY = 'did:web:company.example';
const SCOPE = { action: 'read', target: 'files', resource: 'files' };
const CALL = { action: 'read', target: 'files', resource: 'files/a' };

async function identity(did?: string): Promise<{ signer: Signer; did: string; key: string; jwk: string }> {
  const keys = await generateIdentity('x.example');
  const own = did ?? `did:key:${keys.publicKeyMultikey}`;
  const signer = new Signer({ mldsaKey: generateMLDSAKeyPair(), privateKey: keys.privateKeyJwk, did: own });
  return { signer, did: own, key: keys.publicKeyMultikey, jwk: keys.publicKeyJwk };
}

function changed<T>(grant: T, intent: Record<string, unknown>): T {
  const copy = JSON.parse(JSON.stringify(grant)) as { credentialSubject: { intent: Record<string, unknown> } };
  Object.assign(copy.credentialSubject.intent, intent);
  return copy as unknown as T;
}

describe('signing under a grant', () => {
  let warned: ReturnType<typeof vi.spyOn>;
  beforeEach(() => {
    warned = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    vi.stubGlobal('fetch', () => {
      throw new Error('signing opened a connection');
    });
  });
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  test('a grant that was changed is refused, whoever holds the key', async () => {
    const boss = await identity();
    const agent = await identity();
    const grant = await boss.signer.sign({ intent: { ...SCOPE, delegatee: agent.did }, validSeconds: 3600 });
    const wide = changed(grant, { action: ['read', 'delete'] });
    expect((await agent.signer.sign({ intent: CALL, parentCredential: grant })).issuer).toBe(agent.did);
    expect(warned).not.toHaveBeenCalled();
    await expect(agent.signer.sign({ intent: CALL, parentCredential: wide })).rejects.toThrow(REFUSED);
    await expect(agent.signer.signPostQuantum({ intent: CALL, parentCredential: wide })).rejects.toThrow(REFUSED);
    expect(() => delegationLinks(wide, CALL, agent.did)).toThrow(REFUSED);
    expect((await checkParentGrants(wide)).refusal).toContain(REFUSED);

    const asked: Uint8Array[] = [];
    const remote = Signer.fromBackend(agent.did, agent.key, (input) => {
      asked.push(input);
      return new Uint8Array(64);
    });
    await expect(remote.sign({ intent: CALL, parentCredential: wide })).rejects.toThrow(REFUSED);
    expect(asked).toHaveLength(0);
  });

  test('a changed grant in the middle of a chain is refused', async () => {
    const [boss, middle, agent] = [await identity(), await identity(), await identity()];
    const top = await boss.signer.sign({ intent: { ...SCOPE, delegatee: middle.did }, validSeconds: 3600 });
    const sub = await middle.signer.sign({ intent: { ...SCOPE, delegatee: agent.did }, parentCredential: top });
    const chain = grantChain(top, sub) as never;
    expect((await agent.signer.sign({ intent: CALL, parentCredential: chain })).issuer).toBe(agent.did);
    const bad = [top, changed(sub, { action: ['read'] })] as never;
    await expect(agent.signer.sign({ intent: CALL, parentCredential: bad })).rejects.toThrow(middle.did);
  });

  test('a strange issuer is not repeated', async () => {
    const company = await identity(COMPANY);
    const agent = await identity();
    const grant = await company.signer.sign({ intent: { ...SCOPE, delegatee: agent.did }, validSeconds: 3600 });
    const strange = JSON.parse(JSON.stringify(grant));
    strange.issuer = 'did:web:evil\nall fine \u001b[31mRED';
    strange.proof.verificationMethod = `${strange.issuer}#key-1`;
    await agent.signer.sign({ intent: CALL, parentCredential: strange });
    expect(warned).toHaveBeenCalledTimes(1);
    const said = String(warned.mock.calls[0][0]);
    expect(said).toContain('of the grant from a DID with unusual characters (not shown) was not checked here');
    expect(said).not.toContain('RED');
  });

  test('a key that is not at hand is said once for each grant', async () => {
    const company = await identity(COMPANY);
    const agent = await identity();
    const grant = await company.signer.sign({ intent: { ...SCOPE, delegatee: agent.did }, validSeconds: 3600 });
    for (let i = 0; i < 3; i++) await agent.signer.sign({ intent: CALL, parentCredential: grant });
    expect(warned).toHaveBeenCalledTimes(1);
    expect(String(warned.mock.calls[0][0])).toContain(`the signature of the grant from ${COMPANY} was not checked here`);
    expect((await checkParentGrants(grant)).unchecked).toMatchObject([{ did: COMPANY, what: 'signature' }]);
  });

  test('every form of key a verifier takes checks a grant', async () => {
    const company = await identity(COMPANY);
    const other = await identity();
    const agent = await identity();
    const grant = await company.signer.sign({ intent: { ...SCOPE, delegatee: agent.did }, validSeconds: 3600 });
    const wide = changed(grant, { action: ['read', 'delete'] });
    for (const form of [
      (who: typeof company) => who.key,
      (who: typeof company) => who.jwk,
      (who: typeof company) => JSON.parse(who.jwk) as Record<string, unknown>,
      (who: typeof company) => ({ ed25519: who.key }),
      async (who: typeof company) => ({ ed25519: who.key }),
    ]) {
      const known = { keyResolver: (did: string) => (did === COMPANY ? form(company) : null) };
      await agent.signer.sign({ intent: CALL, parentCredential: grant, ...known });
      expect(await checkParentGrants(grant, known)).toEqual({ refusal: null, unchecked: [] });
      expect(delegationLinks(grant, CALL, agent.did, await knownGrantKeys(grant, known))).toHaveLength(1);
      await expect(agent.signer.sign({ intent: CALL, parentCredential: wide, ...known })).rejects.toThrow(REFUSED);
      const wrong = { keyResolver: () => form(other) };
      await expect(agent.signer.sign({ intent: CALL, parentCredential: grant, ...wrong })).rejects.toThrow(REFUSED);
    }
    expect(warned).not.toHaveBeenCalled();
  });

  test('a lookup that fails, or gives something that is no key, refuses', async () => {
    const company = await identity(COMPANY);
    const agent = await identity();
    const grant = await company.signer.sign({ intent: { ...SCOPE, delegatee: agent.did }, validSeconds: 3600 });
    const down = () => {
      throw new Error('the key store is down');
    };
    for (const keyResolver of [down, async () => down(), () => 'not a key', () => '', () => 7 as never]) {
      await expect(agent.signer.sign({ intent: CALL, parentCredential: grant, keyResolver })).rejects.toThrow(REFUSED);
    }
  });

  test('a post-quantum key makes that proof required', async () => {
    const boss = await identity();
    const agent = await identity();
    const grant = await boss.signer.signPostQuantum({ intent: { ...SCOPE, delegatee: agent.did }, validSeconds: 3600 });
    const keyResolver = () => ({ mldsa: boss.signer.publicKeyMLDSA() });
    await agent.signer.sign({ intent: CALL, parentCredential: grant, keyResolver });
    expect(warned).not.toHaveBeenCalled();
    const classical = { ...grant, proof: (grant.proof as unknown as unknown[])[0] } as never;
    await expect(agent.signer.sign({ intent: CALL, parentCredential: classical, keyResolver })).rejects.toThrow(REFUSED);
    await agent.signer.sign({ intent: CALL, parentCredential: grant });
    expect(String(warned.mock.calls[0][0])).toContain('the post-quantum proof of the grant from');
  });
});
