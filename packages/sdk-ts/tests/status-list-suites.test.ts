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

  // Waits on requireSuites in the core's status list rules.
  it.fails('can name the suites every list must carry', async () => {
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
