/**
 * The standalone status check reads each list proof with the key its own
 * cryptosuite needs: an SLH-DSA proof is checked with the issuer's SLH-DSA
 * key, so an altered SLH-DSA proof value refuses the list. A caller can also
 * require post-quantum proofs or name the suites every list must carry.
 */

import * as crypto from 'crypto';

import {
  Signer,
  StatusList,
  buildStatusListCredential,
  buildStatusListEntry,
  verifyCredentialStatus as checkCredentialStatus,
  encodeEd25519Public,
  generateMLDSA44KeyPair,
  generateSLHDSA128KeyPair,
} from '../src';

type Obj = Record<string, unknown>;

const URL = 'https://status.example/list/1';

async function listed() {
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  const jwk = privateKey.export({ format: 'jwk' }) as { x: string };
  const did = `did:key:${encodeEd25519Public(new Uint8Array(Buffer.from(jwk.x, 'base64url')))}`;
  const slh = generateSLHDSA128KeyPair();
  const signer = new Signer({ privateKey: jwk as never, did, slhdsa128SecretKey: slh.secretKey });
  const list = new StatusList({ statusListId: URL });
  const index = list.allocateIndex();
  const entry = buildStatusListEntry({ statusListCredential: URL, statusListIndex: index });
  const unsigned = buildStatusListCredential({ issuerDid: did, statusList: list }) as unknown as Obj;
  const good = await signer.attachProofHybrid(unsigned, { suites: ['slhdsa128-jcs-2024'] });
  const bad = JSON.parse(JSON.stringify(good)) as Obj;
  const slhProof = (bad.proof as Obj[]).find((p) => p.cryptosuite === 'slhdsa128-jcs-2024')!;
  const value = slhProof.proofValue as string;
  slhProof.proofValue = value.slice(0, -4) + (value.endsWith('AAAA') ? 'BBBB' : 'AAAA');
  const edOnly = await signer.attachProof(unsigned);
  const credential = { issuer: did, credentialStatus: entry };
  const fragment = did.slice('did:key:'.length);
  const keyResolver = (issuer: string, vm: string) =>
    vm.endsWith(`#${fragment}`) ? `${did.slice('did:key:'.length)}` : signer.publicKeySLHDSA128Multikey();
  return { credential, good, bad, edOnly, keyResolver };
}

describe('the standalone status check', () => {
  it('checks the SLH-DSA proof on a list with the SLH-DSA key', async () => {
    const { credential, good, bad, keyResolver } = await listed();
    const run = (list: unknown) => checkCredentialStatus(credential, { fetchStatusList: async () => list, keyResolver });
    expect((await run(good)).ok).toBe(true);
    const refused = await run(bad);
    expect(refused.ok).toBe(false);
    expect(refused.reason).toBe('status_unavailable');
  });

  it('can require a post-quantum proof on every list', async () => {
    const { credential, edOnly, keyResolver } = await listed();
    const run = (requirePostQuantum: boolean) =>
      checkCredentialStatus(credential, { fetchStatusList: async () => edOnly, keyResolver, requirePostQuantum });
    expect((await run(false)).ok).toBe(true);
    expect((await run(true)).ok).toBe(false);
  });

  it('can name the suites every list must carry', async () => {
    const { credential, good, edOnly, keyResolver } = await listed();
    const run = (list: unknown) =>
      checkCredentialStatus(credential, {
        fetchStatusList: async () => list,
        keyResolver,
        requireSuites: ['eddsa-jcs-2022', 'slhdsa128-jcs-2024'],
      });
    expect((await run(good)).ok).toBe(true);
    expect((await run(edOnly)).ok).toBe(false);
  });
});

describe('a status list of an issuer whose DID document lists two post-quantum keys', () => {
  const DID = 'did:web:issuer.example';
  const ML = 'mldsa44-jcs-2024';
  const SLH = 'slhdsa128-jcs-2024';

  async function published() {
    const { privateKey } = crypto.generateKeyPairSync('ed25519');
    const slh = generateSLHDSA128KeyPair();
    const signer = new Signer({
      privateKey: privateKey.export({ format: 'jwk' }) as never,
      did: DID,
      mldsa44Key: generateMLDSA44KeyPair(),
      slhdsa128SecretKey: slh.secretKey,
    });
    const method = (n: number, key: string) => ({ id: `${DID}#key-${n}`, type: 'Multikey', controller: DID, publicKeyMultibase: key });
    const document = (...keys: Array<'ml' | 'slh'>) => {
      const methods = [method(1, edKey)];
      if (keys.includes('ml')) methods.push(method(2, signer.publicKeyMLDSA44Multikey()));
      if (keys.includes('slh')) methods.push(method(3, signer.publicKeySLHDSA128Multikey()));
      return { id: DID, verificationMethod: methods, assertionMethod: methods.map((m) => m.id) };
    };
    const edKey = await signer.getPublicKeyMultikey();
    const list = new StatusList({ statusListId: URL });
    const entry = buildStatusListEntry({ statusListCredential: URL, statusListIndex: list.allocateIndex() });
    const unsigned = buildStatusListCredential({ issuerDid: DID, statusList: list }) as unknown as Obj;
    const signed = (suites: string[]) =>
      suites.length ? signer.attachProofHybrid(unsigned, { suites: suites as never }) : signer.attachProof(unsigned);
    const check = async (suites: string[], ...keys: Array<'ml' | 'slh'>) => {
      const listed = await signed(suites);
      const result = await checkCredentialStatus(
        { issuer: DID, credentialStatus: entry },
        { fetchStatusList: async () => listed, fetchDidDocument: async () => document(...keys) }
      );
      return result.ok;
    };
    return check;
  }

  it('needs a proof for each of them: one does not stand in for the other', async () => {
    const check = await published();
    expect(await check([], 'ml', 'slh')).toBe(false);
    expect(await check([ML], 'ml', 'slh')).toBe(false);
    expect(await check([SLH], 'ml', 'slh')).toBe(false);
    expect(await check([ML, SLH], 'ml', 'slh')).toBe(true);
  });

  it('asks for the proofs of the listed keys only', async () => {
    const check = await published();
    expect(await check([], 'ml')).toBe(false);
    expect(await check([ML], 'ml')).toBe(true);
    expect(await check([], 'slh')).toBe(false);
    expect(await check([SLH], 'slh')).toBe(true);
    expect(await check([])).toBe(true);
  });
});
