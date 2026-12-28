/**
 * The names every Vouch Protocol SDK shares, attacked: for a good input and a
 * bad one, each call gives the answer it should. An empty list trusts nobody.
 * The identity chain check is the one place where `trustedRoot` and the key
 * map go together, because they are two different things.
 */

import * as crypto from 'crypto';
import * as dns from 'dns';
import * as fs from 'fs';
import * as http from 'http';
import type * as net from 'net';
import * as path from 'path';

import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

import * as sdk from '../src';
import {
  AgentIdentity,
  Credential,
  SidecarClient,
  Signer,
  VERSION,
  Verifier,
  buildAgentIdentityCredential,
  buildRecognizedIssuer,
  enrollDevice,
  generateDidKeyIdentity,
  generateIdentity,
  generateSLHDSA128KeyPair,
  signAiSdkTools,
  signMastraTools,
  verify,
  verifyDelegatedChain,
  verifyDelegationChain,
  verifyIdentityChain,
  verifyProofSet,
} from '../src';
import type {
  AiSdkSignOptions,
  BuildAgentIdentityCredentialOptions,
  SidecarClientConfig,
  SidecarSignOptions,
  TrustedRoot,
  VerifierConfig,
  VerifyDelegatedChainOptions,
  VerifyIdentityChainOptions,
  VerifyOptions,
  VerifyOutcome,
  VouchCredential,
} from '../src';
import { TRUSTED_ROOT_NEEDS_KEY } from '../src/fleet';
import { generateMLDSAKeyPair } from '../src/data-integrity-hybrid';

type Obj = Record<string, unknown>;

const ED = 'eddsa-jcs-2022';
const ML = 'mldsa44-jcs-2024';
const SLH = 'slhdsa128-jcs-2024';

// The did:web names here are published by nobody: their documents are looked
// for and not found, at once, so no test reaches the network.
beforeEach(() => {
  vi.spyOn(dns.promises, 'lookup').mockRejectedValue(Object.assign(new Error('offline'), { code: 'ENOTFOUND' }));
});
afterEach(() => {
  vi.restoreAllMocks();
});

/** The cryptosuite of each proof a credential carries, in order. */
function suitesOf(credential: unknown): string[] {
  const proof = (credential as Obj).proof;
  const proofs = Array.isArray(proof) ? proof : [proof];
  return proofs.map((p) => (p as Obj).cryptosuite as string);
}

/** A result as it prints. */
function answer(result: VerifyOutcome): Obj {
  return { json: JSON.stringify(result), valid: result.valid, reason: result.reason };
}

/** A root, an agent, a grant from the root, and an action the agent signed under it. */
async function chained() {
  const root = await AgentIdentity.create(undefined, { persist: false });
  const agent = await AgentIdentity.create(undefined, { persist: false });
  const grant = (await root.delegate({
    action: 'read',
    target: 'reports',
    resource: 'reports/',
    to: agent.did,
  })) as VouchCredential;
  const action = await agent.sign({
    action: 'read',
    target: 'reports',
    resource: 'reports/q3',
    parentCredential: grant,
  });
  return { root, agent, grant, action };
}

describe('trustedRoot in verify: who may start a delegation chain', () => {
  const CASES: Array<{
    name: string;
    now: string;
    credential: Obj;
    trustedRoots?: string[];
    expected: string | null;
  }> = JSON.parse(
    fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'delegation-chain', 'vector.json'), 'utf8')
  ).cases;

  test('the shared cases hold accepted and refused chains', () => {
    expect(CASES.filter((c) => c.expected === null).length).toBeGreaterThan(0);
    expect(CASES.filter((c) => c.expected !== null).length).toBeGreaterThan(10);
  });

  for (const c of CASES) {
    test(`the chain cases: ${c.name}`, async () => {
      const now = new Date(c.now);
      const chain = await verifyDelegationChain(c.credential, { now, trustedRoot: c.trustedRoots });
      expect(chain).toBe(c.expected);

      const rest = { now, allowDidResolution: false, replayStore: false } as const;
      const listed = await Verifier.verify(c.credential, undefined, 30, { ...rest, trustedRoot: c.trustedRoots });

      // One root can be written as one DID, with no list around it.
      if (c.trustedRoots?.length === 1) {
        const one = c.trustedRoots[0];
        expect(await verifyDelegationChain(c.credential, { now, trustedRoot: one })).toBe(chain);
        const single = await Verifier.verify(c.credential, undefined, 30, { ...rest, trustedRoot: one });
        expect(answer(single)).toEqual(answer(listed));
      }
    });
  }

  test('one DID, a list and a map all trust the root', async () => {
    const { root, agent, action } = await chained();
    const forms: TrustedRoot[] = [root.did, [root.did], { [root.did]: root.publicKeyJwk }];
    for (const form of forms) {
      const result = await verify(action, agent.publicKeyJwk, { trustedRoot: form, replayStore: false });
      expect(result.valid, result.reason).toBe(true);
    }
  });

  test('another root is refused', async () => {
    const { agent, action } = await chained();
    const stranger = await generateDidKeyIdentity();
    for (const form of [stranger.did, [stranger.did], { [stranger.did]: stranger.publicKeyJwk }] as TrustedRoot[]) {
      const result = await verify(action, agent.publicKeyJwk, { trustedRoot: form, replayStore: false });
      expect(result.valid).toBe(false);
      expect(result.code).toBe('untrusted_principal');
    }
  });

  test('a tampered credential is refused', async () => {
    const { root, agent, action } = await chained();
    const tampered = JSON.parse(JSON.stringify(action)) as Obj;
    ((tampered.credentialSubject as Obj).intent as Obj).resource = 'reports/payroll';
    const result = await verify(tampered, agent.publicKeyJwk, { trustedRoot: root.did, replayStore: false });
    expect(result.valid).toBe(false);
  });

  test('the wrong key for the issuer is refused', async () => {
    const { root, action } = await chained();
    const other = await generateDidKeyIdentity();
    const result = await verify(action, other.publicKeyJwk, { trustedRoot: root.did, replayStore: false });
    expect(result.valid).toBe(false);
  });

  test('an empty list trusts nobody', async () => {
    const { agent, action } = await chained();
    const result = await verify(action, agent.publicKeyJwk, { trustedRoot: [], replayStore: false });
    expect(result.valid).toBe(false);
    expect(result.code).toBe('untrusted_principal');
    expect(await verifyDelegationChain(action as never, { trustedRoot: [] })).not.toBeNull();
    // An empty map too.
    const map = await verify(action, agent.publicKeyJwk, { trustedRoot: {}, replayStore: false });
    expect(map.valid).toBe(false);
  });

  test('Credential.verify takes the root', async () => {
    const { root, agent, action } = await chained();
    const cred = new Credential(action);
    const roots = { trustedRoot: root.did };
    const first = await cred.verify(agent.publicKeyJwk as never, roots);
    expect(first.valid, first.reason).toBe(true);
    // The same credential a second time is a replay.
    expect((await cred.verify(agent.publicKeyJwk as never, roots)).valid).toBe(false);
  });

  test('Credential.verify refuses another root', async () => {
    const { agent, action } = await chained();
    const stranger = await generateDidKeyIdentity();
    const cred = new Credential(action);
    const refused = await cred.verify(agent.publicKeyJwk as never, { trustedRoot: stranger.did });
    expect(refused.valid).toBe(false);
    expect(refused.code).toBe('untrusted_principal');
  });

  test('left out, a chained credential is refused', async () => {
    const { agent, action } = await chained();
    const result = await verify(action, agent.publicKeyJwk, { replayStore: false });
    expect(result.valid).toBe(false);
    expect(result.code).toBe('untrusted_principal');
  });

  test('a Set is a list and a Map is a map, in verify and the Verifier', async () => {
    const { root, agent, action } = await chained();
    const key = JSON.parse(root.publicKeyJwk);
    for (const form of [new Set([root.did]), new Map([[root.did, key]])]) {
      const result = await verify(action, agent.publicKeyJwk, { trustedRoot: form as never, replayStore: false });
      expect(result.valid, result.reason).toBe(true);
      const made = await new Verifier({ trustedRoot: form as never }).checkVouchCredential(action, {
        replayStore: false,
      });
      expect(made.valid, made.reason).toBe(true);
    }
    const stranger = await AgentIdentity.create(undefined, { persist: false });
    const other = await verify(action, agent.publicKeyJwk, {
      trustedRoot: new Set([stranger.did]) as never,
      replayStore: false,
    });
    expect(other.valid).toBe(false);
    const text = 'trustedRoot must be a {did: key} map or a list of DIDs';
    for (const bad of [5, true]) {
      await expect(verify(action, agent.publicKeyJwk, { trustedRoot: bad as never })).rejects.toThrow(
        new TypeError(text)
      );
      expect(() => new Verifier({ trustedRoot: bad as never })).toThrow(new TypeError(text));
    }
  });

  test('a list entry that is no DID is an error', async () => {
    const { agent, action } = await chained();
    await expect(verify(action, agent.publicKeyJwk, { trustedRoot: [5 as never] })).rejects.toThrow(TypeError);
    await expect(verify(action, agent.publicKeyJwk, { trustedRoot: 'not a did' })).rejects.toThrow(/DID or a domain/);
    await expect(verify(action, agent.publicKeyJwk, { trustedRoot: ['not a did'] })).rejects.toThrow(
      /DID or a domain/
    );
  });

  test('AgentIdentity.verify takes the root', async () => {
    const { root, agent, action } = await chained();
    const checker = await AgentIdentity.create(undefined, { persist: false });
    const result = await checker.verify(action, {
      publicKey: agent.publicKeyJwk,
      trustedRoot: root.did,
      replayStore: false,
    });
    expect(result.valid, result.reason).toBe(true);
  });
});

describe('trustedRoot on a Verifier', () => {
  test('a map trusts the roots it names', async () => {
    const { root, action } = await chained();
    const stranger = await generateDidKeyIdentity();
    const roots = { [root.did]: JSON.parse(root.publicKeyJwk) };
    const wrong = { [stranger.did]: JSON.parse(stranger.publicKeyJwk) };
    for (const map of [roots, wrong]) {
      const result = await new Verifier({ trustedRoot: map }).checkVouchCredential(action, { replayStore: false });
      expect(result.valid).toBe(map === roots);
    }
  });

  test('one DID or a list names the starting point, and its key is found from the DID', async () => {
    const { root, action } = await chained();
    for (const form of [root.did, [root.did]] as Array<VerifierConfig['trustedRoot']>) {
      const result = await new Verifier({ trustedRoot: form }).checkVouchCredential(action, { replayStore: false });
      expect(result.valid, result.reason).toBe(true);
    }
    const stranger = await generateDidKeyIdentity();
    const refused = await new Verifier({ trustedRoot: [stranger.did] }).checkVouchCredential(action, {
      replayStore: false,
    });
    expect(refused.valid).toBe(false);
    expect(refused.code).toBe('untrusted_principal');
  });

  test('a DID named without a key joins the keyed ones added later', async () => {
    const { root, action } = await chained();
    const other = await generateIdentity('other.example');
    const verifier = new Verifier({ trustedRoot: root.did });
    verifier.addTrustedRoot(other.did!, other.publicKeyJwk);
    const result = await verifier.checkVouchCredential(action, { replayStore: false });
    expect(result.valid, result.reason).toBe(true);
  });

  test('an empty list or map trusts nobody', async () => {
    const { action } = await chained();
    const configs: VerifierConfig[] = [{ trustedRoot: [] }, { trustedRoot: {} }];
    const answers: Obj[] = [];
    for (const config of configs) {
      const result = await new Verifier(config).checkVouchCredential(action, { replayStore: false });
      expect(result.valid).toBe(false);
      expect(result.code).toBe('untrusted_principal');
      answers.push(answer(result));
    }
    expect(answers[0]).toEqual(answers[1]);
  });

  test("a call's own trustedRoot replaces the verifier's", async () => {
    const { root, action } = await chained();
    const stranger = await generateDidKeyIdentity();
    const verifier = new Verifier({ trustedRoot: [stranger.did] });
    const result = await verifier.checkVouchCredential(action, { trustedRoot: root.did, replayStore: false });
    expect(result.valid, result.reason).toBe(true);
    // null says "none for this call".
    const trusting = new Verifier({ trustedRoot: root.did });
    const none = await trusting.checkVouchCredential(action, { trustedRoot: null as never, replayStore: false });
    expect(none.valid).toBe(false);
  });

  test('a bad DID or key is an error when the verifier is made', () => {
    expect(() => new Verifier({ trustedRoot: 'not a did' })).toThrow(/DID or a domain/);
    expect(() => new Verifier({ trustedRoot: [7 as never] })).toThrow(TypeError);
    expect(() => new Verifier({ trustedRoot: { 'did:web:a.example': '{"kty":"RSA"}' } })).toThrow(
      /not a usable Ed25519 public key/
    );
  });
});

describe('trustedRoot in the fleet check: who may issue the first credential', () => {
  async function fleet() {
    const root = await AgentIdentity.create(undefined, { persist: false });
    const device = await AgentIdentity.create(undefined, { persist: false });
    const grant = await enrollDevice(root, {
      deviceDid: device.did,
      action: 'charge',
      target: 'api.bank',
      resource: 'https://api.bank/invoices',
    });
    const action = await device.sign({
      action: 'charge',
      target: 'api.bank',
      resource: 'https://api.bank/invoices/42',
      parentCredential: grant,
    });
    return { root, device, grant, action };
  }

  /** A fleet answer without the parts that are objects of their own. */
  const shown = (r: Awaited<ReturnType<typeof verifyDelegatedChain>>): Obj => ({
    ok: r.ok,
    reason: r.reason,
    code: r.code,
    rootDid: r.rootDid,
    leaf: r.leaf?.credentialId,
  });

  test('a map accepts the good chain and no other', async () => {
    const { root, grant, action } = await fleet();
    const stranger = await generateDidKeyIdentity();
    const tampered = JSON.parse(JSON.stringify(action)) as Obj;
    ((tampered.credentialSubject as Obj).intent as Obj).resource = 'https://api.bank/invoices/evil';
    const maps = [{ [root.did]: root.publicKeyJwk }, { [stranger.did]: stranger.publicKeyJwk }, {}];
    for (const map of maps) {
      for (const chain of [
        [grant, action],
        [grant, tampered],
      ]) {
        const result = await verifyDelegatedChain(chain, { trustedRoot: map, replayStore: false });
        expect(result.ok).toBe(map === maps[0] && chain[1] === action);
      }
    }
  });

  test('one DID or a list: the key is found from the DID', async () => {
    const { root, device, grant, action } = await fleet();
    for (const form of [root.did, [root.did]] as TrustedRoot[]) {
      const result = await verifyDelegatedChain([grant, action], { trustedRoot: form, replayStore: false });
      expect(result.ok, result.reason).toBe(true);
      expect(result.rootDid).toBe(root.did);
      expect(result.leaf?.issuer).toBe(device.did);
    }
    // The answer is the one the map gives.
    const keyed = await verifyDelegatedChain([grant, action], {
      trustedRoot: { [root.did]: root.publicKeyJwk },
      replayStore: false,
    });
    const keyless = await verifyDelegatedChain([grant, action], { trustedRoot: root.did, replayStore: false });
    expect(shown(keyless)).toEqual(shown(keyed));
  });

  test('a DID that is not the first issuer is refused', async () => {
    const { device, grant, action } = await fleet();
    const stranger = await generateDidKeyIdentity();
    for (const form of [stranger.did, [stranger.did], [device.did]] as TrustedRoot[]) {
      const result = await verifyDelegatedChain([grant, action], { trustedRoot: form, replayStore: false });
      expect(result.ok).toBe(false);
      expect(result.reason).toContain('is not in trustedRoot');
      expect(result.code).toBe('untrusted_principal');
    }
  });

  test('a tampered chain is refused with a DID alone too', async () => {
    const { root, grant, action } = await fleet();
    const tampered = JSON.parse(JSON.stringify(grant)) as Obj;
    ((tampered.credentialSubject as Obj).intent as Obj).resource = 'https://api.bank/';
    const result = await verifyDelegatedChain([tampered, action], { trustedRoot: root.did, replayStore: false });
    expect(result.ok).toBe(false);
  });

  test('a root whose key cannot be found is refused, and nothing is fetched', async () => {
    const root = await AgentIdentity.create('root.example', { persist: false });
    const device = await AgentIdentity.create(undefined, { persist: false });
    const grant = await enrollDevice(root, { deviceDid: device.did, action: 'a', target: 't', resource: 'r/' });
    const action = await device.sign({ action: 'a', target: 't', resource: 'r/1', parentCredential: grant });
    // Even a DID document served for the root is never asked for.
    const doc = { id: root.did, verificationMethod: [] };
    const fetched = vi.spyOn(globalThis, 'fetch').mockImplementation((async () =>
      new Response(JSON.stringify(doc), { status: 200 })) as never);
    // A bare domain in the list means its did:web, so it names the root. Its
    // key is not at hand, online or offline, so it is refused before anything
    // is read. A did:key beside it does not help.
    const stranger = await generateDidKeyIdentity();
    for (const form of ['root.example', root.did, [root.did], [stranger.did, root.did]] as TrustedRoot[]) {
      for (const allowDidResolution of [false, true, undefined]) {
        const result = await verifyDelegatedChain([grant, action], {
          trustedRoot: form,
          allowDidResolution,
          replayStore: false,
        });
        expect(result.ok).toBe(false);
        expect(result.reason).toBe(TRUSTED_ROOT_NEEDS_KEY);
        expect(result.code).toBeUndefined();
      }
    }
    // A did:key whose key does not read back is refused the same way.
    for (const broken of ['did:key:zzzz', 'did:key:z6Mk', stranger.did.slice(0, -2), [stranger.did, 'did:key:zzzz']]) {
      const result = await verifyDelegatedChain([grant, action], { trustedRoot: broken, replayStore: false });
      expect(result.ok).toBe(false);
      expect(result.reason).toBe(TRUSTED_ROOT_NEEDS_KEY);
    }
    expect(fetched).not.toHaveBeenCalled();
    expect(TRUSTED_ROOT_NEEDS_KEY).toBe(
      'a trusted root given without its key must be an Ed25519 did:key: give its key too, a fleet root is always a key you hold'
    );
    // With its key, the same chain passes.
    const keyed = await verifyDelegatedChain([grant, action], {
      trustedRoot: { [root.did]: root.publicKeyJwk },
      allowDidResolution: false,
      replayStore: false,
    });
    expect(keyed.ok, keyed.reason).toBe(true);
  });

  test('an empty list trusts nobody, like an empty map', async () => {
    const { grant, action } = await fleet();
    const list = await verifyDelegatedChain([grant, action], { trustedRoot: [], replayStore: false });
    const map = await verifyDelegatedChain([grant, action], { trustedRoot: {}, replayStore: false });
    const none = await verifyDelegatedChain([grant, action], { replayStore: false });
    expect(list.ok).toBe(false);
    expect(shown(list)).toEqual(shown(map));
    expect(shown(list)).toEqual(shown(none));
  });

  test('a list that is not a map of keys is refused for a DID with no key', async () => {
    const { grant, action } = await fleet();
    const result = await verifyDelegatedChain([grant, action], {
      trustedRoot: ['did:web:nobody.example'],
      replayStore: false,
    });
    expect(result.ok).toBe(false);
    expect(result.reason).toBe(TRUSTED_ROOT_NEEDS_KEY);
  });

  test('a list entry that is not text is an error', async () => {
    const { grant, action } = await fleet();
    await expect(verifyDelegatedChain([grant, action], { trustedRoot: [5 as never] })).rejects.toThrow(TypeError);
  });

  test('a value that is not text, a list or a map is an error, before the chain is read', async () => {
    // As in Python: the same TypeError verify gives.
    const { grant, action } = await fleet();
    const text = 'trustedRoot must be a {did: key} map or a list of DIDs';
    for (const bad of [5, 5.5, true, false, () => 'did:key:z6Mk']) {
      for (const chain of [[grant, action], []]) {
        await expect(verifyDelegatedChain(chain, { trustedRoot: bad as never })).rejects.toThrow(new TypeError(text));
      }
    }
    await expect(
      verifyDelegatedChain([grant, action], { trustedRoot: new Map([[5, 'key']]) as never })
    ).rejects.toThrow(new TypeError('trustedRoot keys must be DIDs (strings)'));
  });

  test('a Set is a list and a Map is a map, as in Python', async () => {
    const { root, grant, action } = await fleet();
    const key = JSON.parse(root.publicKeyJwk);
    for (const form of [new Set([root.did]), new Map([[root.did, key]]), (function* () { yield root.did; })()]) {
      const result = await verifyDelegatedChain([grant, action], { trustedRoot: form as never, replayStore: false });
      expect(result.ok, result.reason).toBe(true);
      expect(result.rootDid).toBe(root.did);
    }
    // Another root in a Set is still nobody we trust.
    const stranger = await AgentIdentity.create(undefined, { persist: false });
    const other = await verifyDelegatedChain([grant, action], {
      trustedRoot: new Set([stranger.did]) as never,
      replayStore: false,
    });
    expect(other.ok).toBe(false);
    // A Set holding a DID with no key at hand needs the key, as a list does.
    const needs = await verifyDelegatedChain([grant, action], {
      trustedRoot: new Set(['did:web:yourcompany.com']) as never,
      replayStore: false,
    });
    expect(needs.reason).toBe(TRUSTED_ROOT_NEEDS_KEY);
    await expect(verifyDelegatedChain([grant, action], { trustedRoot: new Set([5]) as never })).rejects.toThrow(
      TypeError
    );
  });

  test('text that is not a DID gets the same answer as a did:web with no key', async () => {
    // As in Python, .NET and Swift: refused, with nothing read.
    const { root, grant, action } = await fleet();
    const multikey = root.did.slice('did:key:'.length);
    const forms: TrustedRoot[] = [
      '',
      'not a did',
      'did:key:',
      'DID:KEY:' + multikey,
      ' ' + root.did,
      root.did + ' ',
      [root.did, ''],
      ['did:key:'],
      // Keys of small order: all zero, and 01 00..00.
      'did:key:z6MkeTG3bFFSLYVU7VqhgZxqr6YzpaGrQtFMh1uvqGy1vDnP',
      [root.did, 'did:key:z6MkeXATEjyXENzBXBxgC5EHk2JE5aqd7qMGGtDpLUH1e2Sj'],
    ];
    for (const form of forms) {
      for (const chain of [[grant, action], []]) {
        const result = await verifyDelegatedChain(chain, { trustedRoot: form, replayStore: false });
        expect(shown(result)).toEqual({
          ok: false,
          reason: TRUSTED_ROOT_NEEDS_KEY,
          code: undefined,
          rootDid: undefined,
          leaf: undefined,
        });
      }
    }
  });

  test('a post-quantum root grant gets one answer, by DID alone or by map', async () => {
    // The root signs its grant with Ed25519 and ML-DSA-44. The fleet check
    // pins the root's Ed25519 key and takes no ML-DSA-44 key, so it refuses
    // the grant. Named by its DID alone, the key is read from the DID and
    // pinned the same way, so every form gives the same answer, as in Python.
    const keys = await generateDidKeyIdentity();
    const root = new Signer({ mldsaKey: generateMLDSAKeyPair(), privateKey: keys.privateKeyJwk, did: keys.did });
    const device = await AgentIdentity.create(undefined, { persist: false });
    const grant = await root.signPostQuantum({
      intent: { action: 'charge', target: 'api.bank', resource: 'https://api.bank/invoices', delegatee: device.did },
    });
    expect(suitesOf(grant)).toEqual([ED, ML]);
    const action = await device.sign({
      action: 'charge',
      target: 'api.bank',
      resource: 'https://api.bank/invoices/42',
      parentCredential: grant,
    });
    const map = { [keys.did]: keys.publicKeyJwk };
    const forms: VerifyDelegatedChainOptions[] = [
      { trustedRoot: keys.did },
      { trustedRoot: [keys.did] },
      { trustedRoot: map },
    ];
    for (const form of forms) {
      const result = await verifyDelegatedChain([grant, action], {
        ...form,
        allowDidResolution: false,
        replayStore: false,
      });
      expect(result.ok).toBe(false);
      expect(result.reason).toBe('credential 0 needs an ML-DSA key');
    }
  });
});

describe('pinnedKeys in the identity chain check: keys you already hold', () => {
  async function identityChain() {
    const rootKeys = await generateIdentity('root.example');
    const issuerKeys = await generateIdentity('issuer.example');
    const agentKeys = await generateIdentity('agent.example');
    const root = Signer.fromKeypair(rootKeys);
    const issuer = Signer.fromKeypair(issuerKeys);
    const agent = Signer.fromKeypair(agentKeys);
    const recognized = await buildRecognizedIssuer(root, { issuerDid: issuerKeys.did! });
    const identity = await buildAgentIdentityCredential(issuer, {
      subjectDid: agentKeys.did!,
      attributes: { owner: 'Acme' },
    });
    const keys: Record<string, string> = {
      [rootKeys.did!]: rootKeys.publicKeyJwk,
      [issuerKeys.did!]: issuerKeys.publicKeyJwk,
      [agentKeys.did!]: agentKeys.publicKeyJwk,
    };
    return { rootDid: rootKeys.did!, agentDid: agentKeys.did!, agent, recognized, identity, keys };
  }

  test('good keys pass and bad ones do not', async () => {
    const { rootDid, agentDid, recognized, identity, keys } = await identityChain();
    const stranger = await generateIdentity();
    const wrong = { ...keys, [rootDid]: stranger.publicKeyJwk };
    for (const map of [keys, wrong, {}]) {
      const result = await verifyIdentityChain(identity, recognized, { trustedRoot: rootDid, pinnedKeys: map });
      expect(result.ok).toBe(map === keys);
    }
    const good = await verifyIdentityChain(identity, recognized, { trustedRoot: rootDid, pinnedKeys: keys });
    expect(good.agentDid).toBe(agentDid);
    expect(good.rootDid).toBe(rootDid);
  });

  test('left out, no key is held, as before', async () => {
    const { rootDid, recognized, identity } = await identityChain();
    const result = await verifyIdentityChain(identity, recognized, { trustedRoot: rootDid });
    expect(result.ok).toBe(false);
  });

  test('trustedRoot goes together with the key map', async () => {
    const { rootDid, recognized, identity, keys } = await identityChain();
    // The one root you trust, and the keys you hold: two different things.
    const result = await verifyIdentityChain(identity, recognized, { trustedRoot: rootDid, pinnedKeys: keys });
    expect(result.ok, result.reason).toBe(true);
  });

  test('the keys are used for the action credential too', async () => {
    const { rootDid, agent, recognized, identity, keys } = await identityChain();
    const stranger = await generateIdentity('agent.example');
    const fromStranger = await Signer.fromKeypair(stranger).sign({ action: 'read', target: 't', resource: 'r' });
    const genuine = await agent.sign({ action: 'read', target: 't', resource: 'r' });
    for (const actionCredential of [genuine, fromStranger] as unknown as Obj[]) {
      const rest = { trustedRoot: rootDid, actionCredential, replayStore: false } as const;
      const result = await verifyIdentityChain(identity, recognized, { ...rest, pinnedKeys: keys });
      expect(result.ok).toBe(actionCredential === (genuine as unknown));
    }
  });

  test('an agent the key map leaves out is refused', async () => {
    const { rootDid, agentDid, agent, recognized, identity, keys } = await identityChain();
    const { [agentDid]: _left, ...withoutAgent } = keys;
    const actionCredential = (await agent.sign({ action: 'read', target: 't', resource: 'r' })) as unknown as Obj;
    const rest = { trustedRoot: rootDid, actionCredential, allowDidResolution: false, replayStore: false } as const;
    const result = await verifyIdentityChain(identity, recognized, { ...rest, pinnedKeys: withoutAgent });
    expect(result.ok).toBe(false);
  });

  test('the revocation callback is still asked', async () => {
    const { rootDid, recognized, identity, keys } = await identityChain();
    const asked: unknown[] = [];
    const result = await verifyIdentityChain(identity, recognized, {
      trustedRoot: rootDid,
      pinnedKeys: keys,
      isRevoked: (credential) => {
        asked.push(credential);
        return credential === identity;
      },
    });
    expect(asked.length).toBeGreaterThan(0);
    expect(result.ok).toBe(false);
  });
});

describe('buildAgentIdentityCredential', () => {
  test('makes an AgentIdentityCredential with one signature, Ed25519', async () => {
    const issuer = Signer.fromKeypair(await generateDidKeyIdentity());
    const credential = await buildAgentIdentityCredential(issuer, {
      subjectDid: 'did:web:agent.example',
      attributes: { owner: 'Acme' },
    });
    expect(credential.type).toContain('AgentIdentityCredential');
    expect(suitesOf(credential)).toEqual([ED]);
  });
});

describe('signPostQuantum and attachProofSet on a Signer', () => {
  const INTENT = { action: 'read', target: 'reports', resource: 'reports/q3' };
  // One SLH-DSA signature takes a few seconds, so these tests make few of them and get more time.
  const SLOW = 120_000;

  async function signers() {
    const keys = await generateDidKeyIdentity();
    const slh = generateSLHDSA128KeyPair();
    return {
      keys,
      slh,
      plain: new Signer({ mldsaKey: generateMLDSAKeyPair(), privateKey: keys.privateKeyJwk, did: keys.did }),
      withSlh: new Signer({ mldsaKey: generateMLDSAKeyPair(), privateKey: keys.privateKeyJwk, did: keys.did, slhdsa128SecretKey: slh.secretKey }),
    };
  }

  test('sign makes one signature, Ed25519, whatever keys the signer holds', async () => {
    const { plain, withSlh } = await signers();
    expect(suitesOf(await plain.sign({ intent: INTENT }))).toEqual([ED]);
    expect(suitesOf(await withSlh.sign({ intent: INTENT }))).toEqual([ED]);
  });

  test('without an SLH-DSA key: Ed25519 and ML-DSA-44', async () => {
    const { plain } = await signers();
    expect(suitesOf(await plain.signPostQuantum({ intent: INTENT }))).toEqual([ED, ML]);
  });

  test(
    'with an SLH-DSA key: Ed25519, ML-DSA-44 and SLH-DSA, and it verifies',
    async () => {
      const { keys, slh, withSlh } = await signers();
      const credential = await withSlh.signPostQuantum({ intent: INTENT });
      expect(suitesOf(credential)).toEqual([ED, ML, SLH]);

      const options: VerifyOptions = {
        mldsaPublicKey: withSlh.publicKeyMLDSA(),
        slhdsa128PublicKey: slh.publicKey,
        requireSuites: [ED, ML, SLH],
        replayStore: false,
      };
      const good = await verify(credential, keys.publicKeyJwk, options);
      expect(good.valid, good.reason).toBe(true);
      // A changed credential does not verify, and neither does another issuer's key.
      const tampered = JSON.parse(JSON.stringify(credential)) as Obj;
      ((tampered.credentialSubject as Obj).intent as Obj).resource = 'reports/payroll';
      expect((await verify(tampered, keys.publicKeyJwk, options)).valid).toBe(false);
      const other = await generateDidKeyIdentity();
      expect((await verify(credential, other.publicKeyJwk, options)).valid).toBe(false);
      // Without the SLH-DSA key the set is not accepted either.
      const noSlh = await verify(credential, keys.publicKeyJwk, { ...options, slhdsa128PublicKey: undefined });
      expect(noSlh.valid).toBe(false);
    },
    SLOW
  );

  test(
    'the suites option picks them by name',
    async () => {
      const { withSlh } = await signers();
      // Ed25519 with SLH-DSA alone.
      expect(suitesOf(await withSlh.signPostQuantum({ intent: INTENT, postQuantumSuites: [SLH] }))).toEqual([ED, SLH]);
      // Ed25519 with ML-DSA-44 alone, from a signer that also holds an SLH-DSA key.
      expect(suitesOf(await withSlh.signPostQuantum({ intent: INTENT, postQuantumSuites: [ML] }))).toEqual([ED, ML]);
    },
    SLOW
  );

  test('a bad request is refused', async () => {
    const { plain, keys } = await signers();
    const refusal = async (run: () => Promise<unknown>): Promise<string> => {
      try {
        await run();
      } catch (error) {
        return `${(error as Error).name}: ${(error as Error).message}`;
      }
      return 'accepted';
    };
    const bad = [
      { intent: INTENT, postQuantumSuites: [] },
      { intent: INTENT, postQuantumSuites: [ML, ML] },
      { intent: INTENT, postQuantumSuites: [SLH] }, // this signer holds no SLH-DSA key
      { intent: { action: 'read' } },
    ];
    for (const options of bad) {
      const made = await refusal(() => plain.signPostQuantum(options as never));
      expect(made).not.toBe('accepted');
    }
    const backend = Signer.fromBackend(keys.did, keys.publicKeyJwk, () => new Uint8Array(64));
    const made = await refusal(() => backend.signPostQuantum({ intent: INTENT }));
    expect(made).not.toBe('accepted');
  });

  test('a subclass that changes a signing call changes what the signer does', async () => {
    const { keys } = await signers();
    const calls: string[] = [];
    class Counting extends Signer {
      override async signPostQuantum(opts: Parameters<Signer['signPostQuantum']>[0]): Promise<VouchCredential> {
        calls.push('signPostQuantum');
        return super.signPostQuantum(opts);
      }
      override async attachProofSet(credential: Obj, opts?: Parameters<Signer['attachProofSet']>[1]): Promise<Obj> {
        calls.push('attachProofSet');
        return super.attachProofSet(credential, opts);
      }
    }
    const signer = new Counting({ mldsaKey: generateMLDSAKeyPair(), privateKey: keys.privateKeyJwk, did: keys.did });
    await signer.signPostQuantum({ intent: INTENT });
    await signer.attachProofSet({ id: 'urn:x' });
    expect(calls).toEqual(['signPostQuantum', 'attachProofSet']);
  });

  test(
    'attachProofSet adds the signatures the signer holds keys for',
    async () => {
      const { plain, withSlh, slh, keys } = await signers();
      const document = { '@context': ['https://www.w3.org/ns/credentials/v2'], id: 'urn:uuid:1', issuer: keys.did };
      const created = new Date('2026-12-24T09:00:00Z');
      // Without an SLH-DSA key: Ed25519 and ML-DSA-44.
      expect(suitesOf(await plain.attachProofSet(document, { created }))).toEqual([ED, ML]);
      // With one: all three. The suites option can leave SLH-DSA out.
      const made = await withSlh.attachProofSet(document, { created });
      expect(suitesOf(made)).toEqual([ED, ML, SLH]);
      expect(suitesOf(await withSlh.attachProofSet(document, { created, suites: [ML] }))).toEqual([ED, ML]);

      // The set verifies with the three keys. It does not once the document
      // changes, or without the SLH-DSA key.
      const ed25519 = crypto.createPublicKey({ key: JSON.parse(keys.publicKeyJwk), format: 'jwk' });
      const setKeys = { mldsaPublicKey: withSlh.publicKeyMLDSA(), slhdsa128PublicKey: slh.publicKey };
      expect(verifyProofSet(made, ed25519, setKeys)).toBe(true);
      expect(verifyProofSet({ ...made, id: 'urn:uuid:2' }, ed25519, setKeys)).toBe(false);
      expect(verifyProofSet(made, ed25519, { mldsaPublicKey: setKeys.mldsaPublicKey })).toBe(false);
    },
    SLOW
  );

  test('attachProofSet replaces an earlier proof, and a bad choice is refused', async () => {
    const { plain } = await signers();
    const signed = await plain.attachProof({ id: 'urn:x' });
    expect(suitesOf(await plain.attachProofSet(signed))).toEqual([ED, ML]);
    await expect(plain.attachProofSet({ id: 'urn:x' }, { suites: [] })).rejects.toThrow(/postQuantumSuites names/);
    await expect(plain.attachProofSet({ id: 'urn:x' }, { suites: [SLH] })).rejects.toThrow(/holds no SLH-DSA/);
  });
});

describe('postQuantum and timeoutSeconds on the sidecar client', () => {
  /** The path each call to the sidecar went to. */
  /** The paths a client asks for, read by a small server on this computer. */
  async function withSidecar<T>(run: (url: string, paths: string[]) => Promise<T>): Promise<T> {
    const paths: string[] = [];
    const server = http.createServer((request, response) => {
      paths.push(new URL(request.url ?? '/', 'http://127.0.0.1').pathname);
      request.resume();
      request.on('end', () => {
        response.writeHead(200, { 'content-type': 'application/json' });
        response.end('{"id":"urn:x"}');
      });
    });
    await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
    try {
      const port = (server.address() as net.AddressInfo).port;
      return await run(`http://127.0.0.1:${port}`, paths);
    } finally {
      await new Promise<void>((done) => server.close(() => done()));
    }
  }

  async function pathsFor(options: Array<SidecarSignOptions | undefined>): Promise<string[]> {
    return withSidecar(async (url, paths) => {
      const client = new SidecarClient({ url, token: 'tok' });
      for (const option of options) await client.sign({ action: 'read' }, option);
      return paths;
    });
  }

  test('postQuantum asks for the post-quantum signatures', async () => {
    expect(await pathsFor([{ postQuantum: true }, { postQuantum: false }, {}, undefined])).toEqual([
      '/sign/hybrid',
      '/sign',
      '/sign',
      '/sign',
    ]);
  });

  test('postQuantum null counts as left out, and any value that reads as true asks', async () => {
    expect(
      await pathsFor([
        { postQuantum: null as unknown as boolean },
        { postQuantum: 1 as unknown as boolean },
        { postQuantum: '' as unknown as boolean },
      ])
    ).toEqual(['/sign', '/sign/hybrid', '/sign']);
  });

  /** How long a client waits on each call, in milliseconds. */
  async function waitOf(config: SidecarClientConfig): Promise<number | undefined> {
    return withSidecar(async (url, paths) => {
      const client = new SidecarClient({ url, token: 'tok', ...config });
      await client.health();
      expect(paths).toEqual(['/health']);
      return (client as unknown as { timeout: number }).timeout;
    });
  }

  test('timeoutSeconds counts in seconds', async () => {
    expect(await waitOf({ timeoutSeconds: 2 })).toBe(2000);
    expect(await waitOf({ timeoutSeconds: 0.5 })).toBe(500);
    expect(await waitOf({})).toBe(10000);
    expect(await waitOf({ timeoutSeconds: undefined })).toBe(10000);
    expect(await waitOf({ timeoutSeconds: Infinity })).toBe(Infinity);
  });

  test('a wait that is not a number of 0 or more is refused when the client is made', () => {
    for (const bad of [-1, NaN, '10']) {
      expect(() => new SidecarClient({ token: 'tok', timeoutSeconds: bad as never })).toThrow(RangeError);
    }
  });

  test('a call that outlasts the wait fails', async () => {
    const held: http.ServerResponse[] = [];
    const server = http.createServer((_request, response) => {
      held.push(response);
    });
    await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
    try {
      const url = `http://127.0.0.1:${(server.address() as net.AddressInfo).port}`;
      const client = new SidecarClient({ url, token: 'tok', timeoutSeconds: 0.02 });
      await expect(client.health()).rejects.toThrow(/did not answer within 0\.02 seconds/);
    } finally {
      for (const response of held) response.destroy();
      server.closeAllConnections();
      await new Promise<void>((done) => server.close(() => done()));
    }
  });
});

describe('parentCredential on the tool helpers', () => {
  type Tool = { execute: (input: unknown, options: unknown) => Promise<unknown> };

  async function people() {
    const root = await AgentIdentity.create(undefined, { persist: false });
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const grant = await root.delegate({
      action: 'readDay',
      target: 'calendar',
      resource: 'calendar:alice',
      to: agent.did,
    });
    return { root, agent, grant };
  }

  function readDay(ran: string[]) {
    return {
      description: 'Read one day of a calendar',
      execute: async (input: { user: string; day: string }) => {
        ran.push(`${input.user}/${input.day}`);
        return `free on ${input.day}`;
      },
    };
  }

  for (const [label, signTools] of [
    ['signAiSdkTools', signAiSdkTools],
    ['signMastraTools', signMastraTools],
  ] as const) {
    test(`${label}: signs under the grant and refuses a call outside it`, async () => {
      const { root, agent, grant } = await people();
      const ran: string[] = [];
      const signed: Obj[] = [];
      const tools = signTools(
        { readDay: readDay(ran) },
        {
          signer: agent,
          resource: 'calendar:{user}/{day}',
          onSigned: (c) => signed.push(c as unknown as Obj),
          parentCredential: grant,
        }
      ) as unknown as { readDay: Tool };
      const inside = await tools.readDay.execute({ user: 'alice', day: 'mon' }, {});
      const outside = await tools.readDay.execute({ user: 'bob', day: 'mon' }, {});
      expect(inside).toBe('free on mon');
      expect(String(outside)).toContain('Refused by Vouch Protocol, so the tool did not run');
      expect(ran).toEqual(['alice/mon']);
      // The one credential is signed under the grant: its chain starts at the root.
      expect(signed).toHaveLength(1);
      const chain = (signed[0].credentialSubject as Obj).delegationChain as Obj[];
      expect(chain.map((link) => link.issuer)).toEqual([root.did]);
      const checked = await verify(signed[0], agent.publicKeyJwk, { trustedRoot: root.did, replayStore: false });
      expect(checked.valid, checked.reason).toBe(true);
    });
  }

});

describe('valid and reason on the answer of verify', () => {
  test('an accepted credential: valid is true and there is no reason', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const credential = await agent.sign({ action: 'read', target: 't', resource: 'r' });
    const result: VerifyOutcome = await verify(credential, agent.publicKeyJwk, { replayStore: false });
    expect(result.valid).toBe(true);
    expect(result.reason).toBeUndefined();
  });

  test('a refused credential: valid is false and reason says why', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const credential = await agent.sign({ action: 'read', target: 't', resource: 'r' });
    const other = await generateDidKeyIdentity();
    const results = [
      await verify(credential, other.publicKeyJwk, { replayStore: false }),
      await verify('not a credential'),
      await new Verifier().checkVouchCredential({ ...credential, issuer: 'did:web:nobody.example' }),
      Verifier.checkStructureOnly({}),
    ];
    for (const result of results) {
      expect(result.valid).toBe(false);
      expect(typeof result.reason).toBe('string');
    }
  });

  test('a credential shown twice is refused the second time', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const credential = await agent.sign({ action: 'read', target: 't', resource: 'r' });
    expect((await verify(credential, agent.publicKeyJwk)).valid).toBe(true);
    const again = await verify(credential, agent.publicKeyJwk);
    expect(again.valid).toBe(false);
    expect(again.reason).toBe('this credential was already used');
    expect(again.code).toBe('nonce_replay');
  });

  test('the structure-only check has them too', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const credential = await agent.sign({ action: 'read', target: 't', resource: 'r' });
    const good = Verifier.checkStructureOnly(credential);
    expect(good.valid).toBe(true);
    expect(good.reason).toBeUndefined();
  });

  test('a printed or copied result keeps valid and reason', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const credential = await agent.sign({ action: 'read', target: 't', resource: 'r' });
    const other = await generateDidKeyIdentity();
    const good = await verify(credential, agent.publicKeyJwk, { replayStore: false });
    const bad = await verify(credential, other.publicKeyJwk, { replayStore: false });
    expect(Object.keys(good).sort()).toEqual(['issuerKey', 'passport', 'valid']);
    for (const result of [good, bad]) {
      for (const copy of [{ ...result }, JSON.parse(JSON.stringify(result)) as VerifyOutcome, structuredClone(result)]) {
        expect(copy.valid).toBe(result.valid);
        expect(copy.reason).toBe(result.reason);
      }
    }
    expect(bad).toEqual({ valid: false, passport: null, reason: bad.reason, help: bad.help });
  });
});

describe('the types of these names', () => {
  test('each name fits its type, and a wrong value does not', () => {
    // Compile-time: the type check of this file (tsconfig.tests.json) fails
    // if a line below stops fitting, or if a line marked as an error compiles.
    const key = 'z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
    const verifyOptions: VerifyOptions[] = [
      { trustedRoot: 'did:web:a.example' },
      { trustedRoot: ['a.example', 'did:web:b.example'] },
      { trustedRoot: { 'did:web:a.example': key } },
    ];
    const verifierConfigs: VerifierConfig[] = [
      { trustedRoot: 'did:web:a.example' },
      { trustedRoot: ['did:web:a.example'] },
      { trustedRoot: { 'did:web:a.example': { kty: 'OKP', crv: 'Ed25519', x: 'x' } } },
    ];
    const fleetOptions: VerifyDelegatedChainOptions[] = [
      { trustedRoot: 'did:web:a.example' },
      { trustedRoot: ['did:web:a.example'] },
      { trustedRoot: { 'did:web:a.example': key } },
    ];
    const identityOptions: VerifyIdentityChainOptions[] = [
      { trustedRoot: 'did:web:a.example', pinnedKeys: { 'did:web:a.example': key } },
    ];
    const sidecarOptions: SidecarSignOptions[] = [{ postQuantum: true }];
    const clientConfigs: SidecarClientConfig[] = [{ timeoutSeconds: 10 }];
    const toolOptions: Array<Pick<AiSdkSignOptions, 'parentCredential'>> = [{ parentCredential: {} }];
    const result: VerifyOutcome = { valid: true, passport: null };
    const version: string = VERSION;

    // @ts-expect-error a trusted root is a DID, a list of DIDs or a map
    const wrongRoot: VerifyOptions = { trustedRoot: 5 };
    // @ts-expect-error a trusted root is text, a list of text or a map
    const wrongConfig: VerifierConfig = { trustedRoot: 5 };
    // @ts-expect-error the keys you hold are a map
    const wrongKeys: VerifyIdentityChainOptions = { trustedRoot: 'did:web:a.example', pinnedKeys: ['a'] };
    // @ts-expect-error the switch is true or false
    const wrongSwitch: SidecarSignOptions = { postQuantum: 'yes' };
    // @ts-expect-error the wait is a number of seconds
    const wrongWait: SidecarClientConfig = { timeoutSeconds: '10' };

    expect(verifyOptions).toHaveLength(3);
    expect(verifierConfigs).toHaveLength(3);
    expect(fleetOptions).toHaveLength(3);
    expect(identityOptions).toHaveLength(1);
    expect([sidecarOptions, clientConfigs, toolOptions].map((list) => list.length)).toEqual([1, 1, 1]);
    expect(result.valid).toBe(true);
    expect(typeof version).toBe('string');
    expect([wrongRoot, wrongConfig, wrongKeys, wrongSwitch, wrongWait]).toHaveLength(5);
  });
});

describe('VERSION is the version of the package', () => {
  const root = path.join(__dirname, '..');
  const packageVersion = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).version as string;

  test('equals the version in package.json', () => {
    // If this fails, package.json changed: run `node scripts/write-version.mjs` and commit src/version.ts.
    expect(VERSION).toBe(packageVersion);
    expect(sdk.VERSION).toBe(packageVersion);
    expect(VERSION).toMatch(/^\d+\.\d+\.\d+/);
  });

  test('the build writes it first', () => {
    const scripts = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).scripts as Obj;
    expect(String(scripts.build).startsWith('node scripts/write-version.mjs && ')).toBe(true);
    expect(fs.readFileSync(path.join(root, 'src', 'version.ts'), 'utf8')).toContain(
      `export const VERSION: string = '${packageVersion}';`
    );
  });
});

describe('look-alike names stay apart', () => {
  test('defaultExpirySeconds is set once on an identity, validSeconds is for one credential', async () => {
    const keys = await generateDidKeyIdentity();
    const signer = new Signer({ mldsaKey: generateMLDSAKeyPair(), privateKey: keys.privateKeyJwk, did: keys.did, defaultExpirySeconds: 600 });
    const lifetime = (c: VouchCredential): number =>
      (Date.parse(c.validUntil as string) - Date.parse(c.validFrom as string)) / 1000;
    const intent = { action: 'read', target: 't', resource: 'r' };
    expect(lifetime(await signer.sign({ intent }))).toBe(600);
    expect(lifetime(await signer.sign({ intent, validSeconds: 60 }))).toBe(60);
  });

  test('verifyDualProof and verifyProofSet keep their names, and no verifyDual is added', () => {
    expect(typeof sdk.verifyDualProof).toBe('function');
    expect(typeof sdk.verifyProofSet).toBe('function');
    expect('verifyDual' in sdk).toBe(false);
  });

  test('calls that do different things keep their own names', () => {
    expect(typeof Signer.prototype.attachProof).toBe('function');
    // The status check of a credential and the robotics check keep their own names.
    expect(sdk.verifyCredentialStatus).not.toBe(sdk.checkCredentialStatus);
    // Keys alone, and keys with a did:key.
    expect(sdk.generateIdentity).not.toBe(sdk.generateDidKeyIdentity);
  });
});
