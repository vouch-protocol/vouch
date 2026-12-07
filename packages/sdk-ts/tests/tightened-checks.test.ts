/**
 * Checks tightened in this release, through the public TypeScript API.
 */

import * as crypto from 'crypto';

import {
  Signer,
  StatusList,
  Verifier,
  buildStatusListCredential,
  buildStatusListEntry,
  buildVouchCredential,
  chainLinks,
  grantChain,
  grantDigest,
  verify,
  encodeEd25519Public,
  generateMLDSA44KeyPair,
} from '../src';
import { checkCredentialStatus, defaultStatusKeyResolver } from '../src/status-list';

type Obj = Record<string, unknown>;

const INTENT = { action: 'read', target: 't', resource: 'https://api.example/x' };

function signer(): Signer {
  const jwk = crypto.generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' }) as { x: string };
  const did = `did:key:${encodeEd25519Public(new Uint8Array(Buffer.from(jwk.x, 'base64url')))}`;
  return new Signer({ privateKey: jwk as never, did });
}

describe('credential text', () => {
  it('a structure check refuses text that names a member twice', async () => {
    const cred = (await signer().sign({ intent: INTENT })) as unknown as Obj;
    const text = JSON.stringify(cred);
    expect(Verifier.checkStructureOnly(text).isValid).toBe(true);
    const doubled = text.replace('"action":"read"', '"action":"delete","action":"read"');
    expect(doubled).not.toBe(text);
    expect(Verifier.checkStructureOnly(doubled).isValid).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Status list proofs and the post-quantum keys a DID document publishes
// ---------------------------------------------------------------------------

const LIST_URL = 'https://root.example/status/1';
const ROOT = 'did:web:root.example';

async function publishingRoot() {
  const rootKey = crypto.generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' }) as { x: string };
  const ml = generateMLDSA44KeyPair();
  const root = new Signer({ privateKey: rootKey as never, did: ROOT, mldsa44Key: ml });
  const document = {
    id: ROOT,
    verificationMethod: [
      { id: `${ROOT}#key-1`, type: 'Multikey', controller: ROOT, publicKeyMultibase: await root.getPublicKeyMultikey() },
      { id: `${ROOT}#key-2`, type: 'Multikey', controller: ROOT, publicKeyMultibase: root.publicKeyMLDSA44Multikey() },
    ],
    assertionMethod: [`${ROOT}#key-1`, `${ROOT}#key-2`],
  };
  const list = new StatusList({ statusListId: LIST_URL });
  const index = list.allocateIndex();
  const cred = await root.attachProof(
    buildVouchCredential({
      issuerDid: ROOT,
      intent: INTENT as never,
      validSeconds: 300,
      credentialStatus: buildStatusListEntry({ statusListCredential: LIST_URL, statusListIndex: index }) as never,
    }) as unknown as Obj
  );
  const unsignedList = buildStatusListCredential({ issuerDid: ROOT, statusList: list }) as unknown as Obj;
  const classical = (await root.attachProof(unsignedList)) as Obj;
  const pq = (await root.attachProofHybrid(unsignedList)) as Obj;
  return { root, document, cred, classical, pq };
}

function withExtraProof(list: Obj, fields: Obj): Obj {
  const out = JSON.parse(JSON.stringify(list)) as Obj;
  const proofs = (Array.isArray(out.proof) ? out.proof : [out.proof]) as Obj[];
  out.proof = [...proofs, { ...proofs[0], cryptosuite: 'mldsa44-jcs-2024', proofValue: `z${'1'.repeat(60)}`, ...fields }];
  return out;
}

describe('status list proofs', () => {
  async function status(cred: unknown, document: Obj, listed: unknown) {
    return checkCredentialStatus(cred, {
      fetchStatusList: async () => listed,
      fetchDidDocument: async () => document,
    });
  }

  it('refuses a proof whose key the issuer does not list', async () => {
    const { cred, document, classical, pq } = await publishingRoot();
    expect((await status(cred, document, pq)).ok).toBe(true);
    const forged = withExtraProof(classical, { verificationMethod: `${ROOT}#not-in-assertion` });
    expect((await status(cred, document, forged)).ok).toBe(false);
    // A resolver that answers "no key" (null) for the unlisted method.
    const lookup = defaultStatusKeyResolver(async () => document);
    const r = await checkCredentialStatus(cred, {
      fetchStatusList: async () => forged,
      keyResolver: async (issuer: string, vm: string) => {
        try {
          return await lookup(issuer, vm);
        } catch {
          return null;
        }
      },
    });
    expect(r.ok).toBe(false);
    expect(r.reason).toBe('status_unavailable');
  });

  it.each(['mldsa44-jcs-2024', 'mldsa44-jcs-2026'])('refuses a forged ML-DSA-44 proof named %s', async (suite) => {
    const { cred, document, classical } = await publishingRoot();
    const forged = withExtraProof(classical, { cryptosuite: suite, verificationMethod: `${ROOT}#key-2` });
    // The resolver is the caller's own, so only the forged proof is judged.
    const r = await checkCredentialStatus(cred, {
      fetchStatusList: async () => forged,
      keyResolver: defaultStatusKeyResolver(async () => document),
    });
    expect(r.ok).toBe(false);
  });

  it('a standalone check requires the post-quantum keys the issuer publishes', async () => {
    const { cred, document, classical, pq } = await publishingRoot();
    expect((await status(cred, document, pq)).ok).toBe(true);
    const r = await status(cred, document, classical);
    expect(r.ok).toBe(false);
    expect(r.reason).toBe('status_unavailable');
  });
});

describe('a pinned issuer that publishes a post-quantum key', () => {
  it('still needs the post-quantum proof on a grant', async () => {
    const { root, document } = await publishingRoot();
    const agent = signer();
    const roots = { [ROOT]: await root.getPublicKeyMultikey() };
    const run = async (grant: unknown) => {
      const leaf = await agent.sign({ intent: INTENT, parentCredential: grant as never });
      return new Verifier().checkVouchCredential(leaf, {
        trustedRoots: roots,
        fetchDidDocument: async () => document,
        replayStore: false,
      } as never);
    };
    const agentDid = (agent as unknown as { did: string }).did;
    const classical = await root.sign({ intent: { ...INTENT, delegatee: agentDid } as never });
    expect((await run(classical)).isValid).toBe(false);
    const hybrid = await root.attachProofHybrid(
      buildVouchCredential({ issuerDid: ROOT, intent: { ...INTENT, delegatee: agentDid } as never, validSeconds: 300 }) as never
    );
    expect((await run(hybrid)).isValid).toBe(true);
  });

  it('still needs the post-quantum proof on its own credential', async () => {
    const { root, document } = await publishingRoot();
    const key = await root.getPublicKeyMultikey();
    const run = (cred: unknown) =>
      Verifier.verify(cred as Obj, key, 30, { fetchDidDocument: async () => document, replayStore: false } as never);
    expect((await run(await root.sign({ intent: INTENT }))).isValid).toBe(false);
    const hybrid = await root.attachProofHybrid(
      buildVouchCredential({ issuerDid: ROOT, intent: INTENT as never, validSeconds: 300 }) as never
    );
    expect((await run(hybrid)).isValid).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Delegation chains that come back to someone already in them
// ---------------------------------------------------------------------------

describe('a delegation chain that loops', () => {
  function did(s: Signer): string {
    return (s as unknown as { did: string }).did;
  }
  function grantIntent(delegatee: string): Obj {
    return { ...INTENT, delegatee };
  }
  /** A credential built and signed without the signer's own checks. */
  async function handSigned(s: Signer, intent: Obj, extra: Obj = {}): Promise<Obj> {
    const cred = buildVouchCredential({
      issuerDid: did(s),
      intent: { ...intent, delegatee: 'did:web:stand-in.example' } as never,
      validSeconds: 600,
    }) as unknown as Obj;
    const subject = cred.credentialSubject as Obj;
    subject.intent = intent;
    if (!('delegatee' in intent)) delete (subject.intent as Obj).delegatee;
    Object.assign(subject, extra);
    return s.attachProof(cred);
  }

  it('refuses a grant to its own issuer, built or verified', async () => {
    const a = signer();
    expect(() => buildVouchCredential({ issuerDid: did(a), intent: grantIntent(did(a)) as never })).toThrow(
      /delegation_cycle/,
    );
    const self = await handSigned(a, grantIntent(did(a)));
    for (const asGrant of [true, false]) {
      const r = await verify(self, undefined, { trustedRoots: [did(a)], asGrant, replayStore: false } as never);
      expect(r.isValid).toBe(false);
      expect(r.error).toBe('delegation_cycle');
    }
  });

  it('refuses a grant back to the root at the end of an embedded chain', async () => {
    const root = signer();
    const a = signer();
    const g1 = await root.sign({ intent: grantIntent(did(a)) as never, validSeconds: 3600 });
    const back = grantIntent(did(root));
    const g2 = await handSigned(a, back, { delegationChain: chainLinks([g1 as unknown as Obj], back) });
    const r = await verify(g2, undefined, { trustedRoots: [did(root)], asGrant: true, replayStore: false } as never);
    expect(r.isValid).toBe(false);
    expect(r.error).toBe('delegation_cycle');
  });

  it('refuses to sign under a parent chain that already loops', async () => {
    const [root, a, b, c] = [signer(), signer(), signer(), signer()];
    const g1 = await root.sign({ intent: grantIntent(did(a)) as never, validSeconds: 3600 });
    const g2 = await a.sign({ intent: grantIntent(did(b)) as never, parentCredential: g1, validSeconds: 3600 });
    const g3 = await handSigned(b, grantIntent(did(a)), { parentGrantDigest: grantDigest(g2 as never) });
    for (const intent of [INTENT, grantIntent(did(c))]) {
      await expect(a.sign({ intent: intent as never, parentCredential: [g1, g2, g3] as never })).rejects.toThrow(
        /delegation_cycle/,
      );
    }
    expect(() => grantChain([g1, g2] as never, g3 as never)).toThrow(/delegation_cycle/);
  });
});
