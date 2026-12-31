/**
 * A chain counts only while every credential in it and every status list it
 * was checked with still count (tests/test_late_credential.py is the
 * reference). A slow step moves a fake clock past the end of one of them, and
 * the chain is then refused, with the answer a check at that time gives.
 * Nothing touches the network: the status list fetch is replaced here.
 */

import * as crypto from 'crypto';

import { vi } from 'vitest';

import {
  MemoryReplayStore,
  Signer,
  StatusList,
  buildAgentIdentityCredential,
  buildProof,
  buildRecognizedIssuer,
  buildRootOfTrust,
  buildStatusListCredential,
  buildStatusListEntry,
  encodeEd25519Public,
  verifyDelegatedChain,
  verifyIdentityChain,
  type ReplayStore,
} from '../src';
import { ed25519RawPublicKey } from '../src/data-integrity';
import { newEd25519KeyPair } from '../src/ed25519-key';

type Obj = Record<string, unknown>;

const lists = vi.hoisted(() => ({ served: new Map<string, unknown>() }));

vi.mock('../src/safe-fetch', async (original) => {
  const real = await original<typeof import('../src/safe-fetch')>();
  return {
    ...real,
    safeFetchJson: async (url: string) => {
      if (!lists.served.has(url)) throw new Error(`no list at ${url}`);
      return lists.served.get(url);
    },
  };
});

const SKEW = 30;
const INTENT = { action: 'read', target: 'files', resource: 'reports/q3' };
const START = Math.floor(Date.now() / 1000) * 1000;
const at = (seconds: number): Date => new Date(START + seconds * 1000);
const iso = (d: Date): string => d.toISOString().replace(/\.\d{3}Z$/, 'Z');

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(at(0));
  lists.served.clear();
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

/** Moves the clock to `to` seconds when it is asked, then answers. */
function slow<T>(answer: (...args: never[]) => T) {
  const ask = Object.assign(
    (...args: unknown[]): T => {
      ask.asked += 1;
      if (ask.to !== undefined) vi.setSystemTime(at(ask.to));
      return (answer as (...a: unknown[]) => T)(...args);
    },
    { to: undefined as number | undefined, asked: 0 },
  );
  return ask;
}

/** A shared store on the computer's clock, slow when told to be. */
function slowStore() {
  const inner = new MemoryReplayStore();
  const mark = slow((key: string, until: number) => inner.checkAndMark(key, until, Date.now()));
  const store: ReplayStore = { checkAndMark: async (key, until) => mark(key, until) };
  return { store, mark };
}

interface Key {
  did: string;
  method: string;
  priv: crypto.KeyObject;
  multikey: string;
}

function newKey(): Key {
  const { privateKey, publicKey } = newEd25519KeyPair();
  const multikey = encodeEd25519Public(ed25519RawPublicKey(publicKey)!);
  const did = `did:key:${multikey}`;
  return { did, method: `${did}#${multikey}`, priv: privateKey, multikey };
}

function sign(key: Key, body: Obj): Obj {
  return { ...body, proof: buildProof(body, { privateKey: key.priv, verificationMethod: key.method, created: new Date() }) };
}

function credential(key: Key, seconds: number, intent: Obj, extra: Obj = {}): Obj {
  const now = new Date();
  return sign(key, {
    '@context': ['https://www.w3.org/ns/credentials/v2', 'https://vouch-protocol.com/contexts/v1'],
    id: `urn:uuid:${crypto.randomUUID()}`,
    type: ['VerifiableCredential', 'VouchCredential'],
    issuer: key.did,
    validFrom: iso(now),
    validUntil: iso(new Date(now.getTime() + seconds * 1000)),
    credentialSubject: { id: key.did, vouchVersion: '1.0', intent },
    ...extra,
  });
}

describe('a fleet chain', () => {
  for (const slowOne of ['the revocation answer', 'the store'] as const) {
    test(`a grant status list that ends during ${slowOne} is refused`, async () => {
      const [root, device] = [newKey(), newKey()];
      const url = 'https://company.example/status/devices';
      const grant = credential(
        root,
        3600,
        { ...INTENT, delegatee: device.did },
        { credentialStatus: buildStatusListEntry({ statusListCredential: url, statusListIndex: 3 }) },
      );
      const published = buildStatusListCredential({
        issuerDid: root.did,
        statusList: new StatusList({ statusListId: url, statusPurpose: 'revocation' }),
        validFrom: at(0),
        validSeconds: 100,
      }) as unknown as Obj;
      const { proof: _, ...body } = published;
      void _;
      lists.served.set(url, sign(root, body));
      const asked = slow(() => false);
      const { store, mark } = slowStore();
      const moving = slowOne === 'the store' ? mark : asked;
      const check = () =>
        verifyDelegatedChain([grant, credential(device, 60, INTENT)], {
          trustedRoot: { [root.did]: root.multikey },
          revoked: (who: string) => who === device.did && asked(),
          replayStore: store,
        });

      vi.setSystemTime(at(100 + SKEW - 1));
      expect((await check()).ok).toBe(true);
      // A list that still counts when the slow step answers changes nothing.
      moving.to = 100 + SKEW;
      vi.setSystemTime(at(100 + SKEW - 1));
      expect((await check()).ok).toBe(true);
      moving.to = 100 + SKEW + 5;
      vi.setSystemTime(at(100 + SKEW - 1));
      const during = await check();
      expect([during.ok, during.reason]).toEqual([false, 'credential 0 failed verification']);
      // The same answer as a chain checked at that time.
      moving.to = undefined;
      vi.setSystemTime(at(100 + SKEW + 5));
      const direct = await check();
      expect([direct.ok, direct.reason]).toEqual([false, 'credential 0 failed verification']);
    });
  }
});

function newSigner(): Signer {
  const { privateKey, publicKey } = newEd25519KeyPair();
  const did = `did:key:${encodeEd25519Public(ed25519RawPublicKey(publicKey)!)}`;
  return new Signer({ privateKey: JSON.stringify(privateKey.export({ format: 'jwk' })), did });
}

describe('an identity chain', () => {
  const YEAR = 365 * 86400;
  const cases: Array<[string, string, 'the store' | 'the revocation answer']> = [
    ['identity', 'identity_', 'the store'],
    ['recognized', 'recognized_issuer_', 'the store'],
    ['root', 'root_', 'the store'],
    ['recognized', 'recognized_issuer_', 'the revocation answer'],
  ];
  for (const [which, prefix, slowOne] of cases) {
    test(`the ${which} credential that ends during ${slowOne} is refused`, async () => {
      const [root, issuer, agent] = [newSigner(), newSigner(), newSigner()];
      const life = (name: string) => (name === which ? 100 : YEAR);
      const rootCredential = await buildRootOfTrust(root, { name: 'Root', validSeconds: life('root'), validFrom: at(0) });
      const recognized = await buildRecognizedIssuer(root, {
        issuerDid: issuer.getDid(),
        recognizedActions: ['issueAgentIdentity'],
        validSeconds: life('recognized'),
        validFrom: at(0),
      });
      const identity = await buildAgentIdentityCredential(issuer, {
        subjectDid: agent.getDid(),
        attributes: { owner: 'Acme' },
        validSeconds: life('identity'),
        validFrom: at(0),
      });
      const { store, mark } = slowStore();
      const asked = slow(() => false);
      const moving = slowOne === 'the store' ? mark : asked;
      const check = async () =>
        verifyIdentityChain(identity, recognized, {
          trustedRoot: root.getDid(),
          rootCredential,
          actionCredential: (await agent.sign({ intent: INTENT, validFrom: new Date(), validSeconds: 60 })) as unknown as Obj,
          replayStore: store,
          isRevoked: () => asked(),
        });

      vi.setSystemTime(at(100 + SKEW - 1));
      expect((await check()).ok).toBe(true);
      moving.to = 100 + SKEW;
      vi.setSystemTime(at(100 + SKEW - 1));
      expect((await check()).ok).toBe(true);
      moving.to = 100 + SKEW + 5;
      vi.setSystemTime(at(100 + SKEW - 1));
      const during = await check();
      expect([during.ok, during.reason]).toEqual([false, `${prefix}expired`]);
      moving.to = undefined;
      vi.setSystemTime(at(100 + SKEW + 5));
      const direct = await check();
      expect([direct.ok, direct.reason]).toEqual([false, `${prefix}expired`]);
    });
  }
  for (const agentDid of ['did:key', 'did:web'] as const) {
    test(`a ${agentDid} action whose status list ends during the store is refused`, async () => {
      const [root, issuer] = [newSigner(), newSigner()];
      const own = newKey();
      // A did:web agent is found through the key pinned for it.
      const agent: Key =
        agentDid === 'did:key' ? own : { ...own, did: 'did:web:agent.example', method: 'did:web:agent.example#key-1' };
      const rootCredential = await buildRootOfTrust(root, { name: 'Root', validSeconds: YEAR, validFrom: at(0) });
      const recognized = await buildRecognizedIssuer(root, {
        issuerDid: issuer.getDid(),
        recognizedActions: ['issueAgentIdentity'],
        validSeconds: YEAR,
        validFrom: at(0),
      });
      const identity = await buildAgentIdentityCredential(issuer, {
        subjectDid: agent.did,
        attributes: { owner: 'Acme' },
        validSeconds: YEAR,
        validFrom: at(0),
      });
      const url = 'https://agent.example/status/actions';
      const published = buildStatusListCredential({
        issuerDid: agent.did,
        statusList: new StatusList({ statusListId: url, statusPurpose: 'revocation' }),
        validFrom: at(0),
        validSeconds: 100,
      }) as unknown as Obj;
      const { proof: _, ...body } = published;
      void _;
      lists.served.set(url, sign(agent, body));
      const { store, mark } = slowStore();
      const jwk = JSON.stringify(crypto.createPublicKey(agent.priv).export({ format: 'jwk' }));
      const status = { credentialStatus: buildStatusListEntry({ statusListCredential: url, statusListIndex: 3 }) };
      const check = () =>
        verifyIdentityChain(identity, recognized, {
          trustedRoot: root.getDid(),
          rootCredential,
          actionCredential: credential(agent, 60, INTENT, status),
          replayStore: store,
          pinnedKeys: agentDid === 'did:web' ? { [agent.did]: jwk } : undefined,
        });

      vi.setSystemTime(at(100 + SKEW - 1));
      expect((await check()).ok).toBe(true);
      // A list that still counts when the store answers changes nothing.
      mark.to = 100 + SKEW;
      vi.setSystemTime(at(100 + SKEW - 1));
      expect((await check()).ok).toBe(true);
      mark.to = 100 + SKEW + 5;
      vi.setSystemTime(at(100 + SKEW - 1));
      const during = await check();
      expect([during.ok, during.reason]).toEqual([false, 'action_proof_invalid']);
      // The same answer as a chain checked at that time.
      mark.to = undefined;
      vi.setSystemTime(at(100 + SKEW + 5));
      const direct = await check();
      expect([direct.ok, direct.reason]).toEqual([false, 'action_proof_invalid']);
    });
  }
});
