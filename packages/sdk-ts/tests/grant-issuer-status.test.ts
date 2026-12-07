/**
 * A grant issuer whose DID document publishes an ML-DSA-44 key needs that
 * proof on its status lists, even when the caller pinned its Ed25519 key:
 * the verifier still reads its DID document for the status check.
 */

import * as crypto from 'crypto';

import {
  Signer,
  StatusList,
  Verifier,
  buildStatusListCredential,
  buildStatusListEntry,
  buildVouchCredential,
  encodeEd25519Public,
  generateMLDSA44KeyPair,
} from '../src';

type Obj = Record<string, unknown>;

const URL = 'https://root.example/status/1';
const ROOT = 'did:web:root.example';

async function setup() {
  const rootKey = crypto.generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' }) as { x: string };
  const ml = generateMLDSA44KeyPair();
  const root = new Signer({ privateKey: rootKey as never, did: ROOT, mldsa44Key: ml });
  const agentKey = crypto.generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' }) as { x: string };
  const agentDid = `did:key:${encodeEd25519Public(new Uint8Array(Buffer.from(agentKey.x, 'base64url')))}`;
  const agent = new Signer({ privateKey: agentKey as never, did: agentDid });
  const document = {
    id: ROOT,
    verificationMethod: [
      { id: `${ROOT}#key-1`, type: 'Multikey', controller: ROOT, publicKeyMultibase: await root.getPublicKeyMultikey() },
      { id: `${ROOT}#key-2`, type: 'Multikey', controller: ROOT, publicKeyMultibase: root.publicKeyMLDSA44Multikey() },
    ],
    assertionMethod: [`${ROOT}#key-1`, `${ROOT}#key-2`],
  };
  const list = new StatusList({ statusListId: URL });
  const index = list.allocateIndex();
  const unsignedGrant = buildVouchCredential({
    issuerDid: ROOT,
    intent: { action: 'read', target: 't', resource: 'https://api.example/x', delegatee: agentDid } as never,
    validSeconds: 300,
    credentialStatus: buildStatusListEntry({ statusListCredential: URL, statusListIndex: index }) as never,
  }) as unknown as Obj;
  const grant = await root.attachProofHybrid(unsignedGrant);
  const leaf = await agent.sign({
    intent: { action: 'read', target: 't', resource: 'https://api.example/x' },
    parentCredential: grant as never,
  });
  const unsignedList = buildStatusListCredential({ issuerDid: ROOT, statusList: list }) as unknown as Obj;
  const classical = await root.attachProof(unsignedList);
  const pq = await root.attachProofHybrid(unsignedList);
  const run = async (listed: unknown) =>
    new Verifier().checkVouchCredential(leaf, {
      trustedRoots: { [ROOT]: await root.getPublicKeyMultikey() },
      fetchDidDocument: async () => document,
      fetchStatusList: async () => listed,
      replayStore: false,
    } as never);
  return { run, classical, pq };
}

describe('a pinned grant issuer that publishes a post-quantum key', () => {
  it('needs the post-quantum proof on its status lists', async () => {
    const { run, classical } = await setup();
    const r = await run(classical);
    expect(r.isValid).toBe(false);
    expect(r.error).toBe('delegation_status_unavailable');
  });

  // Waits on the core reading a pinned grant issuer's published post-quantum key.
  it.fails('accepts its post-quantum status list', async () => {
    const { run, pq } = await setup();
    expect((await run(pq)).isValid).toBe(true);
  });
});
