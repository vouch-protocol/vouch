/**
 * Post-quantum by default where it was still missing, with the package's real
 * defaults: MCP calls and signed tools, fleet chains, identity chains to a
 * Vouch root (agents and robots), media identity bindings, new identities and
 * the policy builder.
 *
 * Each place signs both proofs (Ed25519 and ML-DSA) by default and takes
 * `postQuantum: false`; each verifier requires the ML-DSA proof by default,
 * takes `requirePostQuantum: false`, checks it with the ML-DSA key pinned for
 * the issuer, and always asks for it once that key is pinned.
 */
import * as crypto from 'crypto';

import { describe, expect, test } from 'vitest';

import {
  ACTION_ISSUE_ROBOT_IDENTITY,
  AgentIdentity,
  CallNotSent,
  PolicyError,
  Rules,
  Signer,
  SoftwareRootOfTrust,
  bindMediaIdentity,
  buildAgentIdentityCredential,
  buildRecognizedIssuer,
  buildRobotIdentityCredential,
  buildRootOfTrust,
  c2paStep,
  callMcpTool,
  computeFileDigest,
  decodeMultikey,
  encodeEd25519Public,
  encodeMLDSAPublic,
  generateDidKeyIdentity,
  generateIdentity,
  generateMLDSAKeyPair,
  issueReplicaIdentity,
  mintRobotIdentity,
  signTools,
  verifyDelegatedChain,
  verifyIdentityChain,
  verifyRobotIdentityChain,
} from '../src/index';
import { useRealPostQuantumDefaults } from './pq-defaults-helper';

useRealPostQuantumDefaults();

type Json = Record<string, unknown>;

const proofsOf = (credential: Json): Json[] => [credential.proof].flat() as Json[];
const suitesOf = (credential: Json): string[] => proofsOf(credential).map((p) => p.cryptosuite as string);
const DUAL = ['eddsa-jcs-2022', 'mldsa44-jcs-2024'];
/** The credential with its ML-DSA proof taken off: the Ed25519 proof alone. */
const stripped = (credential: Json): Json => ({ ...credential, proof: proofsOf(credential)[0] });
const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

/** A did:key signer from a fixed seed, with an ML-DSA key unless `withMldsa` is false. */
function signerOf(byte: number, withMldsa = true): Signer {
  const seed = Buffer.alloc(32, byte);
  const priv = crypto.createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]),
    format: 'der',
    type: 'pkcs8',
  });
  const x = (crypto.createPublicKey(priv).export({ format: 'jwk' }) as { x: string }).x;
  const did = `did:key:${encodeEd25519Public(new Uint8Array(Buffer.from(x, 'base64url')))}`;
  const jwk = JSON.stringify({ kty: 'OKP', crv: 'Ed25519', x, d: seed.toString('base64url') });
  const mldsaKey = withMldsa ? generateMLDSAKeyPair(44, new Uint8Array(32).fill(byte)) : undefined;
  return new Signer({ privateKey: jwk, did, mldsaKey });
}

const pins = (...signers: Signer[]): Record<string, string> =>
  Object.fromEntries(signers.map((s) => [s.getDid(), s.publicKeyMLDSAMultikey()]));

describe('identity chains to a Vouch root', () => {
  const root = signerOf(0x11);
  const issuer = signerOf(0x12);
  const agent = signerOf(0x13);
  const ATTRS = { owner: 'Acme', model: 'm-1' };

  async function chain(postQuantum?: boolean) {
    const rootCredential = await buildRootOfTrust(root, { name: 'Vouch root', postQuantum });
    const recognized = await buildRecognizedIssuer(root, { issuerDid: issuer.getDid(), postQuantum });
    const identity = await buildAgentIdentityCredential(issuer, {
      subjectDid: agent.getDid(),
      attributes: ATTRS,
      postQuantum,
    });
    return { rootCredential, recognized, identity };
  }

  test('each credential carries both proofs by default, and one with the opt-out', async () => {
    const dual = await chain();
    for (const credential of [dual.rootCredential, dual.recognized, dual.identity]) {
      expect(suitesOf(credential)).toEqual(DUAL);
      expect(proofsOf(credential)[1].verificationMethod).toMatch(/#key-2$/);
    }
    const classical = await chain(false);
    for (const credential of [classical.rootCredential, classical.recognized, classical.identity]) {
      expect(suitesOf(credential)).toEqual(['eddsa-jcs-2022']);
    }
  });

  test('a signer with no ML-DSA key, or one held elsewhere, refuses and names the opt-out', async () => {
    const plain = signerOf(0x14, false);
    await expect(buildRootOfTrust(plain, { name: 'r' })).rejects.toThrow(/holds no post-quantum key/);
    await expect(buildRootOfTrust(plain, { name: 'r' })).rejects.toThrow(/postQuantum: false/);
    expect(suitesOf(await buildRootOfTrust(plain, { name: 'r', postQuantum: false }))).toEqual(['eddsa-jcs-2022']);
    const elsewhere = Signer.fromBackend(plain.getDid(), await plain.getPublicKeyMultikey(), () => new Uint8Array(64));
    await expect(buildRecognizedIssuer(elsewhere, { issuerDid: issuer.getDid() })).rejects.toThrow(
      /held elsewhere.*postQuantum: false/
    );
    await expect(buildRootOfTrust(root, { name: 'r', postQuantum: 'yes' as never })).rejects.toThrow(TypeError);
  });

  test('a dual chain verifies with the issuers ML-DSA keys pinned', async () => {
    const { rootCredential, recognized, identity } = await chain();
    const result = await verifyIdentityChain(identity, recognized, {
      trustedRoot: root.getDid(),
      rootCredential,
      mldsaKeys: pins(root, issuer),
    });
    expect(result.ok, result.reason).toBe(true);
    expect(result.attributes).toEqual(ATTRS);
    // Raw key bytes pin the same keys.
    const raw = await verifyIdentityChain(identity, recognized, {
      trustedRoot: root.getDid(),
      mldsaKeys: new Map([
        [root.getDid(), root.publicKeyMLDSA()],
        [issuer.getDid(), issuer.publicKeyMLDSA()],
      ]),
    });
    expect(raw.ok, raw.reason).toBe(true);
  });

  test('a proof set whose issuer has no pinned ML-DSA key is refused', async () => {
    const { recognized, identity } = await chain();
    const none = await verifyIdentityChain(identity, recognized, { trustedRoot: root.getDid() });
    expect(none.ok).toBe(false);
    expect(none.reason).toMatch(/mldsa_key_missing$/);
    const rootOnly = await verifyIdentityChain(identity, recognized, {
      trustedRoot: root.getDid(),
      mldsaKeys: pins(root),
    });
    expect(rootOnly.reason).toBe('identity_mldsa_key_missing');
    // The opt-out does not let an unchecked ML-DSA proof through either.
    const optOut = await verifyIdentityChain(identity, recognized, {
      trustedRoot: root.getDid(),
      requirePostQuantum: false,
    });
    expect(optOut.reason).toMatch(/mldsa_key_missing$/);
  });

  test('a wrong pinned ML-DSA key, or a changed ML-DSA proof, is refused', async () => {
    const { recognized, identity } = await chain();
    const wrong = await verifyIdentityChain(identity, recognized, {
      trustedRoot: root.getDid(),
      mldsaKeys: { ...pins(root), [issuer.getDid()]: agent.publicKeyMLDSAMultikey() },
    });
    expect(wrong.ok).toBe(false);
    expect(wrong.reason).toMatch(/^identity_proof_/);
    const changed = copy(identity);
    const ml = (changed.proof as Json[])[1];
    ml.proofValue = 'u' + Buffer.alloc(2420, 7).toString('base64url');
    const tampered = await verifyIdentityChain(changed, recognized, {
      trustedRoot: root.getDid(),
      mldsaKeys: pins(root, issuer),
    });
    expect(tampered.ok).toBe(false);
    expect(tampered.reason).toMatch(/^identity_proof_/);
  });

  test('a stripped ML-DSA proof is refused, with or without the opt-out, once the key is pinned', async () => {
    const { recognized, identity } = await chain();
    for (const requirePostQuantum of [undefined, false]) {
      const result = await verifyIdentityChain(stripped(identity), recognized, {
        trustedRoot: root.getDid(),
        mldsaKeys: pins(root, issuer),
        requirePostQuantum,
      });
      expect(result.reason).toBe('identity_post_quantum_required');
    }
  });

  test('an Ed25519-only chain is refused by default and taken with the opt-out', async () => {
    const { recognized, identity } = await chain(false);
    const strict = await verifyIdentityChain(identity, recognized, { trustedRoot: root.getDid() });
    expect(strict.ok).toBe(false);
    expect(strict.reason).toMatch(/post_quantum_required$/);
    const loose = await verifyIdentityChain(identity, recognized, {
      trustedRoot: root.getDid(),
      requirePostQuantum: false,
    });
    expect(loose.ok, loose.reason).toBe(true);
    // A pinned ML-DSA key asks for its proof even with the opt-out.
    const pinned = await verifyIdentityChain(identity, recognized, {
      trustedRoot: root.getDid(),
      requirePostQuantum: false,
      mldsaKeys: pins(issuer),
    });
    expect(pinned.reason).toBe('identity_post_quantum_required');
  });

  test("the action credential is checked with the agent's pinned ML-DSA key", async () => {
    const { recognized, identity } = await chain();
    const intent = { action: 'buy', target: 'shop', resource: 'https://shop.example/cart' };
    const opts = { trustedRoot: root.getDid(), mldsaKeys: pins(root, issuer, agent), replayStore: false as const };
    const action = (await agent.sign({ intent })) as unknown as Json;
    expect(suitesOf(action)).toEqual(DUAL);
    const ok = await verifyIdentityChain(identity, recognized, { ...opts, actionCredential: action });
    expect(ok.ok, ok.reason).toBe(true);
    // Without the agent's key, or with its ML-DSA proof stripped, it is refused.
    const unpinned = await verifyIdentityChain(identity, recognized, {
      ...opts,
      mldsaKeys: pins(root, issuer),
      actionCredential: action,
    });
    expect(unpinned.reason).toBe('action_proof_invalid');
    const bare = await verifyIdentityChain(identity, recognized, { ...opts, actionCredential: stripped(action) });
    expect(bare.reason).toBe('action_proof_invalid');
    const classical = (await agent.sign({ intent, postQuantum: false })) as unknown as Json;
    const refused = await verifyIdentityChain(identity, recognized, {
      ...opts,
      mldsaKeys: pins(root, issuer),
      actionCredential: classical,
    });
    expect(refused.reason).toBe('action_proof_invalid');
  });

  test('the post-quantum options are checked before anything is read', async () => {
    const { recognized, identity } = await chain();
    const base = { trustedRoot: root.getDid() };
    await expect(verifyIdentityChain(identity, recognized, { ...base, requirePostQuantum: 1 as never })).rejects.toThrow(
      TypeError
    );
    for (const mldsaKeys of ['u', [1], { [issuer.getDid()]: 'z6Mk' }, { [issuer.getDid()]: new Uint8Array(32) }]) {
      await expect(verifyIdentityChain(identity, recognized, { ...base, mldsaKeys: mldsaKeys as never })).rejects.toThrow(
        TypeError
      );
    }
    // An Ed25519 key is no ML-DSA key, even written with a "u".
    const edAsU = 'u' + Buffer.from(decodeMultikey(await issuer.getPublicKeyMultikey()).rawKey).toString('base64url');
    await expect(
      verifyIdentityChain(identity, recognized, { ...base, mldsaKeys: { [issuer.getDid()]: edAsU } })
    ).rejects.toThrow(TypeError);
  });
});

describe('robot identity chains to a Vouch root', () => {
  const root = signerOf(0x21);
  const maker = signerOf(0x22);
  // The robot's own hardware credential carries both proofs too.
  const robot = signerOf(0x23);

  async function scenario(postQuantum?: boolean) {
    const hw = new SoftwareRootOfTrust(new Uint8Array(32).fill(0x24), 'TPM');
    const hardware = await mintRobotIdentity(robot, hw, { make: 'Acme', model: 'AR-7', serial: 'SN-1', postQuantum });
    const recognized = await buildRecognizedIssuer(root, {
      issuerDid: maker.getDid(),
      recognizedActions: [ACTION_ISSUE_ROBOT_IDENTITY],
      postQuantum,
    });
    const authority = await buildRobotIdentityCredential(maker, {
      robotDid: robot.getDid(),
      hardwareKeyMultibase: await robot.getPublicKeyMultikey(),
      attributes: { make: 'Acme', model: 'AR-7', serial: 'SN-1', owner: 'did:web:acme.example.com' },
      hardwareRootKeyMultibase: hw.publicKeyMultibase(),
      postQuantum,
    });
    return { hardware, recognized, authority };
  }

  const robotKey = async (): Promise<crypto.KeyObject> =>
    crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(decodeMultikey(await robot.getPublicKeyMultikey()).rawKey).toString('base64url') },
      format: 'jwk',
    });

  test("the maker's credential carries both proofs, and the chain needs them", async () => {
    const { hardware, recognized, authority } = await scenario();
    expect(suitesOf(authority)).toEqual(DUAL);
    expect(suitesOf(hardware)).toEqual(DUAL);
    const opts = { trustedRoot: root.getDid(), robotPublicKey: await robotKey() };
    const ok = await verifyRobotIdentityChain(authority, recognized, hardware, { ...opts, mldsaKeys: pins(root, maker, robot) });
    expect(ok.ok, ok.reason).toBe(true);
    expect(ok.hardwareRooted).toBe(true);
    const unpinned = await verifyRobotIdentityChain(authority, recognized, hardware, opts);
    expect(unpinned.reason).toMatch(/mldsa_key_missing$/);
    const bare = await verifyRobotIdentityChain(stripped(authority), recognized, hardware, {
      ...opts,
      mldsaKeys: pins(root, maker, robot),
      requirePostQuantum: false,
    });
    expect(bare.reason).toBe('identity_post_quantum_required');
    // The robot's own credential cut down to its Ed25519 proof is refused too.
    const bareRobot = await verifyRobotIdentityChain(authority, recognized, stripped(hardware), {
      ...opts,
      mldsaKeys: pins(root, maker, robot),
      requirePostQuantum: false,
    });
    expect(bareRobot.ok).toBe(false);
  });

  test('an Ed25519-only robot chain is refused by default and taken with the opt-out', async () => {
    const { hardware, recognized, authority } = await scenario(false);
    expect(suitesOf(authority)).toEqual(['eddsa-jcs-2022']);
    const opts = { trustedRoot: root.getDid(), robotPublicKey: await robotKey() };
    const strict = await verifyRobotIdentityChain(authority, recognized, hardware, opts);
    expect(strict.reason).toMatch(/post_quantum_required$/);
    const loose = await verifyRobotIdentityChain(authority, recognized, hardware, { ...opts, requirePostQuantum: false });
    expect(loose.ok, loose.reason).toBe(true);
    await expect(
      verifyRobotIdentityChain(authority, recognized, hardware, { ...opts, requirePostQuantum: 'no' as never })
    ).rejects.toThrow(TypeError);
  });
});

describe('fleet chains', () => {
  const root = signerOf(0x31);
  const device = signerOf(0x32);
  const INTENT = { action: 'read', target: 'reports', resource: 'reports/q3' };

  async function fleet(postQuantum?: boolean): Promise<Json[]> {
    const grant = (await root.sign({
      intent: { ...INTENT, resource: 'reports', delegatee: device.getDid() },
      validSeconds: 600,
      postQuantum,
    })) as unknown as Json;
    const leaf = (await device.sign({ intent: INTENT, parentCredential: grant as never, postQuantum })) as unknown as Json;
    return [grant, leaf];
  }

  const trustedRoot = (): Record<string, string> => ({ [root.getDid()]: root.getDid().slice('did:key:'.length) });

  test('a dual chain verifies with the ML-DSA keys pinned', async () => {
    const chain = await fleet();
    const ok = await verifyDelegatedChain(chain, { trustedRoot: trustedRoot(), mldsaKeys: pins(root, device), replayStore: false });
    expect(ok.ok, ok.reason).toBe(true);
    const raw = await verifyDelegatedChain(chain, {
      trustedRoot: trustedRoot(),
      mldsaKeys: { [root.getDid()]: root.publicKeyMLDSA(), [device.getDid()]: device.publicKeyMLDSA() },
      replayStore: false,
    });
    expect(raw.ok, raw.reason).toBe(true);
  });

  test("a dual chain with no ML-DSA key for the root, or the leaf's key wrong, is refused", async () => {
    const chain = await fleet();
    const none = await verifyDelegatedChain(chain, { trustedRoot: trustedRoot(), replayStore: false });
    expect(none.ok).toBe(false);
    expect(none.reason).toBe('credential 0 needs an ML-DSA key');
    const wrong = await verifyDelegatedChain(chain, {
      trustedRoot: trustedRoot(),
      mldsaKeys: { ...pins(root), [device.getDid()]: root.publicKeyMLDSAMultikey() },
      replayStore: false,
    });
    expect(wrong.ok).toBe(false);
    expect(wrong.reason).toBe('credential 1 failed verification');
  });

  test('a stripped ML-DSA proof is refused, even with the opt-out, once its key is pinned', async () => {
    const [grant, leaf] = await fleet();
    for (const requirePostQuantum of [undefined, false]) {
      const result = await verifyDelegatedChain([grant, stripped(leaf)], {
        trustedRoot: trustedRoot(),
        mldsaKeys: pins(root, device),
        requirePostQuantum,
        replayStore: false,
      });
      expect(result.ok).toBe(false);
      expect(result.reason).toBe('credential 1 failed verification');
    }
  });

  test('an Ed25519-only chain is refused by default and taken with the opt-out', async () => {
    const chain = await fleet(false);
    const strict = await verifyDelegatedChain(chain, { trustedRoot: trustedRoot(), replayStore: false });
    expect(strict.ok).toBe(false);
    expect(strict.reason).toBe('credential 0 failed verification');
    const loose = await verifyDelegatedChain(chain, {
      trustedRoot: trustedRoot(),
      requirePostQuantum: false,
      replayStore: false,
    });
    expect(loose.ok, loose.reason).toBe(true);
    const pinned = await verifyDelegatedChain(chain, {
      trustedRoot: trustedRoot(),
      requirePostQuantum: false,
      mldsaKeys: pins(device),
      replayStore: false,
    });
    expect(pinned.ok).toBe(false);
    expect(pinned.reason).toBe('credential 1 failed verification');
  });

  test('mldsaKeys must map each DID to an ML-DSA key', async () => {
    const chain = await fleet();
    for (const mldsaKeys of ['u', 5, { [root.getDid()]: 'z6Mk' }, { [root.getDid()]: new Uint8Array(8) }]) {
      await expect(
        verifyDelegatedChain(chain, { trustedRoot: trustedRoot(), mldsaKeys: mldsaKeys as never })
      ).rejects.toThrow(TypeError);
    }
  });
});

describe('MCP calls and signed tools', () => {
  const client = (seen: Json[]) => ({
    listTools: async () => ({
      tools: [
        {
          name: 'read_customer',
          inputSchema: { type: 'object', properties: { id: { type: 'number' } } },
          _meta: { 'com.vouch-protocol/intent': { resource: 'customers/{id}' } },
        },
      ],
    }),
    callTool: async (params: Json) => {
      seen.push(params);
      return 'called';
    },
  });
  const credentialOf = (params: Json): Json => (params._meta as Json)['com.vouch-protocol/credential'] as Json;

  test('each call carries both proofs by default, and one with the opt-out', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const seen: Json[] = [];
    await callMcpTool(agent, client(seen), 'read_customer', { id: 1 }, { target: 'crm' });
    expect(suitesOf(credentialOf(seen[0]))).toEqual(DUAL);
    await agent.call(client(seen), 'read_customer', { id: 2 }, { target: 'crm', postQuantum: false });
    expect(suitesOf(credentialOf(seen[1]))).toEqual(['eddsa-jcs-2022']);
  });

  test('an agent with no ML-DSA key does not send the call, and says how to opt out', async () => {
    const plain = signerOf(0x41, false);
    const seen: Json[] = [];
    const sent = callMcpTool(plain, client(seen), 'read_customer', { id: 1 }, { target: 'crm' });
    await expect(sent).rejects.toThrow(CallNotSent);
    await expect(callMcpTool(plain, client(seen), 'read_customer', { id: 1 }, { target: 'crm' })).rejects.toThrow(
      /holds no post-quantum key.*postQuantum: false/
    );
    expect(seen).toEqual([]);
    await callMcpTool(plain, client(seen), 'read_customer', { id: 1 }, { target: 'crm', postQuantum: false });
    expect(seen).toHaveLength(1);
    await expect(
      callMcpTool(plain, client(seen), 'read_customer', { id: 1 }, { target: 'crm', postQuantum: 'no' as never })
    ).rejects.toThrow(TypeError);
  });

  test('signed tools sign both proofs by default, and one with the opt-out', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const got: Json[] = [];
    const run = (_args: unknown, context: { vouchCredential?: unknown }) => got.push(context.vouchCredential as Json);
    await signTools({ read: run }, { signer: agent }).read({ id: 3 });
    await signTools({ read: run }, { signer: agent, postQuantum: false }).read({ id: 3 });
    expect(suitesOf(got[0])).toEqual(DUAL);
    expect(suitesOf(got[1])).toEqual(['eddsa-jcs-2022']);
    const plain = signerOf(0x42, false);
    await expect(signTools({ read: run }, { signer: plain }).read({ id: 3 })).rejects.toThrow(/holds no post-quantum key/);
    expect(() => signTools({ read: run }, { signer: agent, postQuantum: 1 as never })).toThrow(TypeError);
  });
});

describe('media identity bindings', () => {
  const members = async (extra: Json = {}): Promise<Json> => {
    const keys = await generateDidKeyIdentity();
    const [mldsa] = keys.additionalKeys;
    return {
      seedB64: Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64'),
      mldsaSecretKey: Buffer.from(mldsa.privateKey).toString('base64'),
      mldsaPublicKey: Buffer.from(decodeMultikey(mldsa.publicKey).rawKey).toString('base64'),
      did: keys.did,
      displayName: 'Ana',
      media: 'image',
      content: computeFileDigest(new Uint8Array(8)),
      claimSigner: 'sha256:' + computeFileDigest(new Uint8Array(4)),
      ...extra,
    };
  };
  /** The first object inside the assertion that carries a proof: the identity credential. */
  const credentialIn = (bound: Json): Json => {
    const find = (value: unknown): Json | undefined => {
      if (value === null || typeof value !== 'object') return undefined;
      if (!Array.isArray(value) && 'proof' in value) return value as Json;
      for (const item of Object.values(value)) {
        const found = find(typeof item === 'string' && item.startsWith('{') ? JSON.parse(item) : item);
        if (found !== undefined) return found;
      }
      return undefined;
    };
    const credential = find(JSON.parse(bound.assertion as string));
    expect(credential).toBeDefined();
    return credential!;
  };

  test("binds with the identity's ML-DSA key by default, and with Ed25519 alone on the opt-out", async () => {
    const given = await members();
    expect(suitesOf(credentialIn(bindMediaIdentity(given)))).toEqual(DUAL);
    const { mldsaSecretKey: _s, mldsaPublicKey: _p, ...edOnly } = given;
    expect(suitesOf(credentialIn(bindMediaIdentity({ ...edOnly, postQuantum: false })))).toEqual(['eddsa-jcs-2022']);
  });

  test('refuses with no ML-DSA key, a mismatched one, or a key given beside the opt-out', async () => {
    const given = await members();
    const { mldsaSecretKey: _s, mldsaPublicKey: _p, ...edOnly } = given;
    expect(() => bindMediaIdentity(edOnly)).toThrow(/holds no post-quantum key here.*"postQuantum": false/);
    const other = await members();
    expect(() => bindMediaIdentity({ ...given, mldsaPublicKey: other.mldsaPublicKey })).toThrow(/not one ML-DSA key/);
    expect(() => bindMediaIdentity({ ...given, postQuantum: false })).toThrow(/ML-DSA key goes with/);
  });

  test('a key held elsewhere needs postQuantum: false, and says so', async () => {
    const given = await members();
    const keys = await generateDidKeyIdentity();
    const { seedB64: _seed, mldsaSecretKey: _s, mldsaPublicKey: _p, ...rest } = given;
    const elsewhere = {
      ...rest,
      did: keys.did,
      publicKeyB64: Buffer.from(decodeMultikey(keys.publicKeyMultikey).rawKey).toString('base64'),
    };
    expect(() => bindMediaIdentity(elsewhere)).toThrow(/held elsewhere.*sign with postQuantum: false$/);
    const first = bindMediaIdentity({ ...elsewhere, postQuantum: false });
    expect(typeof first.signingInput).toBe('string');
  });

  test('a check takes requirePostQuantum and pinned ML-DSA keys, of strict types', () => {
    const step = { report: null, readError: 'no manifest', mime: 'audio/wav', media: 'audio', canFetch: false, checkStatus: false, answers: {} };
    expect(c2paStep({ ...step, requirePostQuantum: false }).next).toBe('done');
    const key = generateMLDSAKeyPair().publicKey;
    expect(c2paStep({ ...step, mldsaKeys: { 'did:web:ana.example.com': key } }).next).toBe('done');
    expect(c2paStep({ ...step, mldsaKeys: { 'did:web:ana.example.com': encodeMLDSAPublic(key) } }).next).toBe('done');
    expect(() => c2paStep({ ...step, requirePostQuantum: 'yes' })).toThrow(/requirePostQuantum/);
    expect(() => c2paStep({ ...step, mldsaKeys: { 'did:web:ana.example.com': 'z6Mk' } })).toThrow(TypeError);
  });
});

describe('new identities', () => {
  test('generateIdentity makes an ML-DSA key by default, and signs with both proofs', async () => {
    const keys = await generateIdentity('agent.example.com');
    expect(keys.additionalKeys).toHaveLength(1);
    const [row] = keys.additionalKeys;
    expect(row.id).toBe('#key-2');
    expect(row.alg).toBe('ML-DSA-44');
    expect(row.publicKey.startsWith('u')).toBe(true);
    expect(decodeMultikey(row.publicKey).rawKey).toHaveLength(1312);
    expect(row.privateKey).toHaveLength(2560);
    const signed = (await Signer.fromKeypair(keys).sign({ action: 'read', target: 't', resource: 'r' })) as unknown as Json;
    expect(suitesOf(signed)).toEqual(DUAL);
  });

  test('the opt-out makes an Ed25519-only identity, which signs only with postQuantum: false', async () => {
    const keys = await generateIdentity('old.example.com', { postQuantum: false });
    expect(keys.additionalKeys).toEqual([]);
    await expect(Signer.fromKeypair(keys).sign({ action: 'read', target: 't', resource: 'r' })).rejects.toThrow(
      /holds no post-quantum key/
    );
    const didKey = await generateDidKeyIdentity({ postQuantum: false });
    expect(didKey.additionalKeys).toEqual([]);
  });

  test('the level and the option are checked', async () => {
    const keys = await generateDidKeyIdentity({ postQuantumSuite: 'mldsa65-jcs-2024' });
    expect(keys.additionalKeys[0].alg).toBe('ML-DSA-65');
    await expect(generateIdentity(undefined, { postQuantum: 'yes' as never })).rejects.toThrow(TypeError);
    await expect(generateIdentity(undefined, { postQuantumSuite: 'mldsa99-jcs-2024' })).rejects.toThrow();
  });

  test('a new replica holds an ML-DSA key, so it signs with both proofs', async () => {
    const parent = await AgentIdentity.create(undefined, { persist: false });
    const { replica, grant } = await issueReplicaIdentity(parent, { action: 'read', target: 't', resource: 'r/*' });
    expect(replica.signer.hasMLDSAKey()).toBe(true);
    expect(suitesOf(grant as unknown as Json)).toEqual(DUAL);
  });
});

describe('the policy builder pins ML-DSA keys', () => {
  test('trustKey writes trust.keys, and refuses a second pin of the same DID', async () => {
    const boss = await generateDidKeyIdentity();
    const mldsa = boss.additionalKeys[0].publicKey;
    const rules = new Rules({ target: 'crm', trustedRoot: boss.did })
      .trustKey(boss.did, boss.publicKeyMultikey, mldsa)
      .allow('read_customer', { resource: 'customers/**' });
    expect((rules.toJSON().trust as Json).keys).toEqual({ [boss.did]: { ed25519: boss.publicKeyMultikey, mldsa } });
    expect(rules.trust.keys.get(boss.did)?.mldsa).toBeDefined();
    expect(() => rules.trustKey(boss.did, boss.publicKeyMultikey)).toThrow(PolicyError);
    expect(() => rules.trustKey(boss.did, boss.publicKeyMultikey)).toThrow(/pinned twice: pin them once/);
    // Ed25519 alone is a pin too; a key that is not ML-DSA is refused as the file would refuse it.
    const other = await generateDidKeyIdentity();
    expect(new Rules({ target: 'crm' }).trustKey(other.did, other.publicKeyMultikey).trust.keys.has(other.did)).toBe(true);
    expect(() => new Rules({ target: 'crm' }).trustKey(other.did, other.publicKeyMultikey, other.publicKeyMultikey)).toThrow(
      PolicyError
    );
  });
});
