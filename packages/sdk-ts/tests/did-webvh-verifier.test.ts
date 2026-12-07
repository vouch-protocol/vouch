/**
 * Credentials from did:webvh issuers, through every verifier path.
 *
 * The issuer's key comes from the latest state of its verified log, under the
 * same rules as a did:web document: the key the proof names must be listed in
 * assertionMethod, the state's id must be the DID exactly, and a published
 * ML-DSA-44 key makes the post-quantum proof required. Every fetch is stubbed,
 * and a did:webvh DID never takes the did:web path.
 */
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import { describe, expect, it } from 'vitest';

import { hybridVerificationMethodPair } from '../src/data-integrity-hybrid';
import {
  createDidWebvhLog,
  DEFAULT_WEBVH_RECORD,
  didWebvhToUrl,
  MemoryVersionRecord,
  type DidLogFetcher,
} from '../src/did-webvh';
import { TrustPolicy } from '../src/robotics/handshake';
import { SafeFetchError, type JsonFetcher } from '../src/safe-fetch';
import { Signer } from '../src/signer';
import { defaultStatusKeyResolver } from '../src/status-list';
import { normalizeRoot, TrustedRootError } from '../src/trusted-roots';
import { REASON_NO_KEY, Verifier, verify, verifyDelegationChain } from '../src/verifier';
import {
  ASSERTION_SEED,
  at,
  basic,
  deactivated,
  documentFor,
  genesis,
  Log,
  mk,
  multi,
  privateJwk,
  publicJwk,
  rawPublic,
  S,
  serialize,
  TEMPLATE,
} from './did-webvh-helpers';

type Obj = Record<string, unknown>;

const INTENT = { action: 'read', target: 'ledger', resource: 'https://bank.example.com/ledger' };

/** Serve logs by URL and record every URL fetched; record any did:web fetch. */
function served() {
  const logs = new Map<string, Uint8Array>();
  const fetched: string[] = [];
  const webFetched: string[] = [];
  const fetchDidLog: DidLogFetcher = async (url) => {
    fetched.push(url);
    const body = logs.get(url);
    if (!body) throw new SafeFetchError('the server did not answer 200', 404);
    return body;
  };
  const fetchDidDocument: JsonFetcher = async (url) => {
    webFetched.push(url);
    throw new SafeFetchError('the server did not answer 200', 404);
  };
  const publish = (log: Log, body?: Uint8Array) => {
    logs.set(didWebvhToUrl(log.did), body ?? log.bytes());
    return log;
  };
  return { publish, fetched, webFetched, options: { fetchDidLog, fetchDidDocument } };
}

function signer(did: string, seed = ASSERTION_SEED): Signer {
  return new Signer({ privateKey: privateJwk(seed), did });
}

function rawOf(key: unknown): Uint8Array {
  const jwk = (key as crypto.KeyObject).export({ format: 'jwk' }) as { x: string };
  return new Uint8Array(Buffer.from(jwk.x, 'base64url'));
}

describe('credentials from a did:webvh issuer', () => {
  it('verify with the key from the latest state of the log', async () => {
    const s = served();
    const log = s.publish(basic());
    const cred = await signer(log.did).sign({ intent: INTENT });
    const r = await new Verifier().checkVouchCredential(cred, { ...s.options, replayStore: false });
    expect(r.isValid, r.error).toBe(true);
    expect(r.passport!.iss).toBe(log.did);
    expect(s.fetched).toEqual(['https://example.com/.well-known/did.jsonl']);
    expect((await verify(cred, undefined, { ...s.options, replayStore: false })).isValid).toBe(true);
    expect(s.webFetched).toEqual([]);
  });

  it('verify through the static verifier for a DID with a path', async () => {
    const s = served();
    const log = s.publish(basic('example.com:dids:issuer'));
    const cred = await signer(log.did).sign({ intent: INTENT });
    const r = await Verifier.verify(cred, undefined, 30, { ...s.options, replayStore: false });
    expect(r.isValid, r.error).toBe(true);
    expect(s.fetched).toEqual(['https://example.com/dids/issuer/did.jsonl']);
    expect(s.webFetched).toEqual([]);
  });

  it('refuse a key that is not in assertionMethod', async () => {
    const s = served();
    const state = documentFor(TEMPLATE);
    state.assertionMethod = [];
    const log = s.publish(new Log().create([1], at(0), genesis([1]), state));
    const r = await new Verifier().checkVouchCredential(await signer(log.did).sign({ intent: INTENT }), s.options);
    expect([r.isValid, r.error]).toEqual([false, REASON_NO_KEY]);
  });

  it('never use an update key as a credential key', async () => {
    const s = served();
    const log = s.publish(basic());
    const cred = await signer(log.did, 1).sign({ intent: INTENT });
    const r = await new Verifier().checkVouchCredential(cred, s.options);
    expect([r.isValid, r.error]).toEqual([false, 'the signature does not verify']);
  });

  it('refuse a deactivated issuer', async () => {
    const s = served();
    const log = s.publish(deactivated());
    const r = await new Verifier().checkVouchCredential(await signer(log.did).sign({ intent: INTENT }), s.options);
    expect([r.isValid, r.error]).toEqual([false, REASON_NO_KEY]);
  });

  it('find no key in a log that fails anywhere', async () => {
    const s = served();
    const log = multi();
    const entries = JSON.parse(JSON.stringify(log.entries)) as Obj[];
    (entries[2].proof as Obj[])[0].created = at(2, 1);
    s.publish(log, serialize(entries));
    const r = await new Verifier().checkVouchCredential(await signer(log.did).sign({ intent: INTENT }), s.options);
    expect([r.isValid, r.error]).toEqual([false, REASON_NO_KEY]);
  });

  it('take the key from the latest state', async () => {
    const s = served();
    const log = basic();
    const state = JSON.parse(JSON.stringify(log.entries[0].state)) as Obj;
    (state.verificationMethod as Obj[])[0].publicKeyMultibase = mk(101);
    log.update([1], at(1), {}, state);
    s.publish(log);
    const verifier = new Verifier();
    const old = await verifier.checkVouchCredential(await signer(log.did, 100).sign({ intent: INTENT }), {
      ...s.options,
      replayStore: false,
    });
    expect(old.isValid).toBe(false);
    const current = await verifier.checkVouchCredential(await signer(log.did, 101).sign({ intent: INTENT }), {
      ...s.options,
      replayStore: false,
    });
    expect(current.isValid, current.error).toBe(true);
  });

  it('fetch nothing without resolution', async () => {
    const s = served();
    const log = s.publish(basic());
    const r = await new Verifier().checkVouchCredential(await signer(log.did).sign({ intent: INTENT }), {
      ...s.options,
      allowDidResolution: false,
    });
    expect([r.isValid, r.error]).toEqual([false, REASON_NO_KEY]);
    expect(s.fetched).toEqual([]);
  });

  it('never send a did:web issuer down the did:webvh path', async () => {
    const s = served();
    const cred = await signer('did:web:example.com').sign({ intent: INTENT });
    const r = await new Verifier().checkVouchCredential(cred, s.options);
    expect(r.isValid).toBe(false);
    expect(s.fetched).toEqual([]);
    expect(s.webFetched).toEqual(['https://example.com/.well-known/did.json']);
  });

  it('give up within the fetch budget when the log never arrives', async () => {
    const log = basic();
    const started = Date.now();
    const r = await new Verifier().checkVouchCredential(await signer(log.did).sign({ intent: INTENT }), {
      fetchDidLog: () => new Promise<Uint8Array>(() => {}),
      maxFetchMs: 100,
    });
    expect([r.isValid, r.error]).toEqual([false, REASON_NO_KEY]);
    expect(Date.now() - started).toBeLessThan(5000);
  });

  it('need the post-quantum proof when the state publishes an ML-DSA-44 key', async () => {
    const vector = JSON.parse(
      fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'hybrid-eddsa-mldsa44', 'vector.json'), 'utf8')
    );
    const s = served();
    const state = documentFor(TEMPLATE, { mldsa: true });
    const pqVm = (state.verificationMethod as Obj[])[1];
    pqVm.id = hybridVerificationMethodPair(TEMPLATE + '#key-1').mldsa44;
    (state.assertionMethod as string[])[1] = pqVm.id as string;
    const log = s.publish(new Log().create([1], at(0), genesis([1]), state));
    const sig = signer(log.did);
    // The ML-DSA-44 key pair of the shared hybrid vector, which the state publishes.
    Object.assign(sig as unknown as Obj, {
      mldsa44PublicKey: new Uint8Array(Buffer.from(vector.mldsa44.public_key_b64, 'base64')),
      mldsa44SecretKey: new Uint8Array(Buffer.from(vector.mldsa44.secret_key_b64, 'base64')),
    });
    const verifier = new Verifier();
    const classical = await verifier.checkVouchCredential(await sig.sign({ intent: INTENT }), {
      ...s.options,
      replayStore: false,
    });
    expect([classical.isValid, classical.error]).toEqual([false, 'a post-quantum proof is required']);
    const hybrid = await verifier.checkVouchCredential(await sig.signHybrid({ intent: INTENT }), {
      ...s.options,
      replayStore: false,
    });
    expect(hybrid.isValid, hybrid.error).toBe(true);
  });
});

describe('trusted roots and delegation', () => {
  it('keep a did:webvh root as the exact DID', () => {
    const did = basic().did;
    expect(normalizeRoot(did)).toBe(did);
    for (const bad of [did + '#key-1', did.replace('example.com', '127.0.0.1'), 'did:webvh:{SCID}:example.com']) {
      expect(() => normalizeRoot(bad)).toThrow(TrustedRootError);
    }
    expect(normalizeRoot('example.com')).toBe('did:web:example.com');
  });

  it('let a delegation chain start at a did:webvh root', async () => {
    const s = served();
    const log = s.publish(basic());
    const root = signer(log.did);
    const agent = signer('did:key:' + mk(7), 7);
    const grant = await root.sign({ intent: { ...INTENT, delegatee: 'did:key:' + mk(7) }, validSeconds: 3600 });
    const leaf = await agent.sign({ intent: INTENT, parentCredential: grant as unknown as Obj });
    const leafObj = leaf as unknown as Obj;
    expect(
      await verifyDelegationChain(leafObj, { ...s.options, trustedRoots: [log.did], allowDidResolution: true })
    ).toBeNull();
    expect(
      await verifyDelegationChain(leafObj, { ...s.options, trustedRoots: ['example.com'], allowDidResolution: true })
    ).toBe('untrusted_principal');
    expect(
      await verifyDelegationChain(leafObj, { ...s.options, trustedRoots: [log.did], allowDidResolution: false })
    ).toBe('delegation_issuer_key_unresolved');
    const r = await new Verifier().checkVouchCredential(leaf, {
      ...s.options,
      trustedRoots: [log.did],
      replayStore: false,
    });
    expect(r.isValid, r.error).toBe(true);
    expect(s.webFetched).toEqual([]);
  });

  it('let a trusted root pin the key of a did:webvh issuer', async () => {
    const s = served();
    // Not published: the pinned key is used. The log is still looked for,
    // for the post-quantum keys it may publish.
    const log = basic();
    const verifier = new Verifier({ trustedRoots: { [log.did]: publicJwk(100) } });
    const r = await verifier.checkVouchCredential(await signer(log.did).sign({ intent: INTENT }), {
      ...s.options,
      replayStore: false,
    });
    expect(r.isValid, r.error).toBe(true);
    // A key pinned to the domain is the did:web DID's, never the did:webvh DID's.
    const other = new Verifier({ trustedRoots: { 'example.com': publicJwk(100) } });
    const r2 = await other.checkVouchCredential(await signer(log.did).sign({ intent: INTENT }), s.options);
    expect(r2.isValid).toBe(false);
  });
});

describe('status lists and robotics', () => {
  it('resolve the status list key from the log', async () => {
    const s = served();
    const log = s.publish(basic());
    const resolve = defaultStatusKeyResolver(s.options.fetchDidDocument, s.options.fetchDidLog);
    expect(rawOf(await resolve(log.did, log.did + '#key-1'))).toEqual(rawPublic(100));
    await expect(resolve(log.did, log.did + '#key-9')).rejects.toThrow();
    // The same DID, now deactivated (a fresh resolver: each one keeps what it read).
    const gone = s.publish(deactivated());
    expect(gone.did).toBe(log.did);
    const fresh = defaultStatusKeyResolver(s.options.fetchDidDocument, s.options.fetchDidLog);
    await expect(fresh(gone.did, gone.did + '#key-1')).rejects.toThrow('the DID is deactivated');
    expect(s.webFetched).toEqual([]);
  });

  it('read the did:webvh domain in the robot trust policy', () => {
    const policy = new TrustPolicy({ trustedDomains: ['robots.example.com'] });
    expect(policy.isTrusted(basic('robots.example.com').did)).toBe(true);
    expect(policy.isTrusted(basic('robots.example.org').did)).toBe(false);
    expect(policy.isTrusted(`did:webvh:${S}:127.0.0.1`)).toBe(false);
    expect(policy.isTrusted(`did:webvh:${S}:robots.example.com#x`)).toBe(false);
    expect(policy.isTrusted('did:web:robots.example.com')).toBe(true);
  });
});

// -- the highest version seen, on every verifier path ------------------------

/**
 * Entry 1 lists the assertion key of seed 100 as #key-1; entry 2 replaces it
 * with seed 200's (the old key leaked, say), signed by update key 1.
 */
function rotated(): Log {
  const log = basic();
  const state = JSON.parse(JSON.stringify(log.entries[0].state)) as Obj;
  (state.verificationMethod as Obj[])[0].publicKeyMultibase = mk(200);
  return log.update([1], at(1), {}, state);
}

/** Entry 2 adds an ML-DSA-44 assertion key, so Ed25519 alone is no longer enough. */
function withMldsa(): Log {
  const log = basic();
  return log.update([1], at(1), {}, documentFor(log.did, { mldsa: true }));
}

describe('the record of the highest version seen', () => {
  it('refuses a log served rolled back after the newer one, on every path', async () => {
    const s = served();
    const log = s.publish(rotated());
    const old = await signer(log.did, 100).sign({ intent: INTENT });
    const first = await new Verifier().checkVouchCredential(old, { ...s.options, replayStore: false });
    expect([first.isValid, first.error]).toEqual([false, 'the signature does not verify']);
    expect(DEFAULT_WEBVH_RECORD.get(log.did)).toBe(log.entries[1].versionId);

    // The host now serves entry 1 alone, which lists the old key.
    s.publish(log, log.truncated(1));
    for (const check of [
      () => new Verifier().checkVouchCredential(old, { ...s.options, replayStore: false }),
      () => Verifier.verify(old, undefined, 30, { ...s.options, replayStore: false }),
      () => verify(old, undefined, { ...s.options, replayStore: false }),
    ]) {
      const r = await check();
      expect([r.isValid, r.error]).toEqual([false, REASON_NO_KEY]);
    }
    // What the record prevents: with none, the old key verifies again.
    const none = await new Verifier({ didWebvhRecord: false }).checkVouchCredential(old, {
      ...s.options,
      replayStore: false,
    });
    expect(none.isValid, none.error).toBe(true);
    const oneCall = await verify(old, undefined, { ...s.options, replayStore: false, didWebvhRecord: false });
    expect(oneCall.isValid, oneCall.error).toBe(true);
  });

  it('keeps a rolled-back log from dropping a published ML-DSA-44 key', async () => {
    const s = served();
    const log = s.publish(withMldsa());
    const classical = await signer(log.did).sign({ intent: INTENT });
    const verifier = new Verifier();
    let r = await verifier.checkVouchCredential(classical, { ...s.options, replayStore: false });
    expect([r.isValid, r.error]).toEqual([false, 'a post-quantum proof is required']);
    s.publish(log, log.truncated(1));
    r = await verifier.checkVouchCredential(classical, { ...s.options, replayStore: false });
    expect([r.isValid, r.error]).toEqual([false, REASON_NO_KEY]);
    // Without a record the post-quantum key is gone, and Ed25519 alone passes.
    r = await verifier.checkVouchCredential(classical, { ...s.options, replayStore: false, didWebvhRecord: false });
    expect(r.isValid, r.error).toBe(true);
  });

  it('lets a record of your own replace the default', async () => {
    const s = served();
    const log = s.publish(rotated());
    const mine = new MemoryVersionRecord();
    const verifier = new Verifier({ didWebvhRecord: mine });
    const r = await verifier.checkVouchCredential(await signer(log.did, 200).sign({ intent: INTENT }), {
      ...s.options,
      replayStore: false,
    });
    expect(r.isValid, r.error).toBe(true);
    expect(mine.get(log.did)).toBe(log.entries[1].versionId);
    expect(DEFAULT_WEBVH_RECORD.get(log.did)).toBeNull();

    // A store of the caller's own: anything with get and put.
    const data = new Map<string, string>();
    const shared = {
      get: async (did: string) => data.get(did) ?? null,
      put: async (did: string, versionId: string) => void data.set(did, versionId),
    };
    const r2 = await verify(await signer(log.did, 200).sign({ intent: INTENT }), undefined, {
      ...s.options,
      replayStore: false,
      didWebvhRecord: shared,
    });
    expect(r2.isValid, r2.error).toBe(true);
    expect([...data]).toEqual([[log.did, log.entries[1].versionId]]);

    const cred = await signer(log.did).sign({ intent: INTENT });
    for (const bad of ['record', 7, {}, { get: () => null }]) {
      expect(() => new Verifier({ didWebvhRecord: bad as never })).toThrow(/didWebvhRecord/);
      await expect(verify(cred, undefined, { didWebvhRecord: bad as never })).rejects.toThrow(/didWebvhRecord/);
      await expect(new Verifier().checkVouchCredential(cred, { didWebvhRecord: bad as never })).rejects.toThrow(
        /didWebvhRecord/
      );
      await expect(verifyDelegationChain(cred as unknown as Obj, { didWebvhRecord: bad as never })).rejects.toThrow(
        /didWebvhRecord/
      );
    }
  });

  it('keeps a delegation chain root from being rolled back', async () => {
    const s = served();
    const log = s.publish(rotated());
    const agent = signer('did:key:' + mk(7), 7);
    const grant = await signer(log.did, 100).sign({
      intent: { ...INTENT, delegatee: 'did:key:' + mk(7) },
      validSeconds: 3600,
    });
    const leaf = (await agent.sign({ intent: INTENT, parentCredential: grant as unknown as Obj })) as unknown as Obj;
    const options = { ...s.options, trustedRoots: [log.did], allowDidResolution: true };
    expect(await verifyDelegationChain(leaf, options)).toBe('delegation_signature_invalid');
    // The root is pinned: it stays in the record whatever else comes and goes.
    expect((DEFAULT_WEBVH_RECORD as unknown as { pinned: Map<string, unknown> }).pinned.has(log.did)).toBe(true);
    s.publish(log, log.truncated(1));
    expect(await verifyDelegationChain(leaf, options)).toBe('delegation_issuer_key_unresolved');
    expect(await verifyDelegationChain(leaf, { ...options, didWebvhRecord: false })).toBeNull();
  });

  it('pins the did:webvh trusted roots', async () => {
    const s = served();
    const log = s.publish(basic());
    const record = new MemoryVersionRecord(1);
    const verifier = new Verifier({ didWebvhRecord: record });
    const r = await verifier.checkVouchCredential(await signer(log.did).sign({ intent: INTENT }), {
      ...s.options,
      replayStore: false,
      trustedRoots: [log.did, 'did:web:example.com'],
    });
    expect(r.isValid, r.error).toBe(true);
    expect([...(record as unknown as { pinned: Map<string, unknown> }).pinned.keys()]).toEqual([log.did]);
    for (let n = 0; n < 5; n++) record.put(`did:webvh:${S}:other${n}.example.com`, '1-x');
    expect(record.get(log.did)).toBe(log.entries[0].versionId);
  });
});

describe('a log fetcher of the verifier own', () => {
  it('reads every log through it, and checks each one every time', async () => {
    const s = served();
    const log = basic('example.com:dids:issuer'); // not published
    const cred = await signer(log.did).sign({ intent: INTENT });
    const asked: string[] = [];
    const fetchDidLog: DidLogFetcher = async (url) => {
      asked.push(url);
      return log.bytes();
    };
    const verifier = new Verifier({ fetchDidLog });
    for (let i = 0; i < 2; i++) {
      const r = await verifier.checkVouchCredential(cred, { replayStore: false, fetchDidDocument: s.options.fetchDidDocument });
      expect(r.isValid, r.error).toBe(true);
    }
    expect(asked).toEqual(['https://example.com/dids/issuer/did.jsonl', 'https://example.com/dids/issuer/did.jsonl']);
    // A call's own fetcher wins over the verifier's.
    const r = await verifier.checkVouchCredential(cred, { ...s.options, replayStore: false });
    expect([r.isValid, r.error]).toEqual([false, REASON_NO_KEY]);
    expect(s.fetched).toEqual(['https://example.com/dids/issuer/did.jsonl']);
    expect(asked.length).toBe(2);
  });

  it('must be a function', async () => {
    const log = basic();
    const cred = await signer(log.did).sign({ intent: INTENT });
    expect(() => new Verifier({ fetchDidLog: 'https://example.com/did.jsonl' as never })).toThrow(/fetchDidLog/);
    await expect(verify(cred, undefined, { fetchDidLog: log.bytes() as never })).rejects.toThrow(/fetchDidLog/);
    await expect(verifyDelegationChain(cred as unknown as Obj, { fetchDidLog: 7 as never })).rejects.toThrow(
      /fetchDidLog/
    );
  });

  it('keeps every rule for a log it hands over', async () => {
    const log = withMldsa();
    const classical = await signer(log.did).sign({ intent: INTENT });
    let r = await verify(classical, undefined, { replayStore: false, fetchDidLog: async () => log.bytes() });
    expect([r.isValid, r.error]).toEqual([false, 'a post-quantum proof is required']);
    r = await verify(classical, undefined, { replayStore: false, fetchDidLog: async () => log.truncated(1) });
    expect([r.isValid, r.error]).toEqual([false, REASON_NO_KEY]);
    const other = basic('example.org');
    r = await verify(classical, undefined, { replayStore: false, fetchDidLog: async () => other.bytes() });
    expect([r.isValid, r.error]).toEqual([false, REASON_NO_KEY]);
  });
});

describe('a DID made with createDidWebvhLog', () => {
  it('issues credentials that verify against its log', async () => {
    const { did, log } = createDidWebvhLog(privateJwk(100), 'issuer.example.com', 'agents/billing');
    expect(didWebvhToUrl(did)).toBe('https://issuer.example.com/agents/billing/did.jsonl');
    const cred = await signer(did).sign({ intent: INTENT });
    const r = await verify(cred, undefined, { replayStore: false, fetchDidLog: async () => log });
    expect(r.isValid, r.error).toBe(true);
    expect(r.passport!.iss).toBe(did);
  });
});
