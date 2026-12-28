/**
 * Round-two refusals in the TypeScript SDK: the guard hands the core the text
 * it received, a post-quantum lookup that fails refuses, and a status list
 * with no validFrom cannot meet a tier's statusMaxAge.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import {
  Guard,
  MemoryReplayStore,
  Signer,
  StatusList,
  buildStatusListCredential,
  buildStatusListEntry,
  buildVouchCredential,
  encodeEd25519Public,
  loadPolicy,
  policyFromObject,
  verify,
} from '../src';
import { rawEd25519 } from '../src/intent-freshness';

type Obj = Record<string, unknown>;

function party(): { did: string; signer: Signer } {
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  const jwk = privateKey.export({ format: 'jwk' }) as { x: string };
  const did = `did:key:${encodeEd25519Public(new Uint8Array(Buffer.from(jwk.x, 'base64url')))}`;
  return { did, signer: new Signer({ privateKey: jwk as never, did }) };
}

const INTENT = { action: 'read', target: 'api.example', resource: 'db/x' };

function policy(did: string, extra: Obj = {}) {
  return policyFromObject(
    {
      version: 1,
      target: 'api.example',
      trust: { issuers: [did] },
      checks: { revocation: false },
      rules: [{ did, allow: [{ action: 'read', target: 'api.example', resource: 'db/**', tier: 'critical' }] }],
      ...extra,
    },
    { env: {} },
  );
}

describe('the guard reads the text it received', () => {
  it('refuses a member named twice and a rounded number', async () => {
    const p = party();
    const fresh = async () => JSON.stringify(await p.signer.sign({ intent: { ...INTENT, amount: 9007199254740992 } as never }));
    const check = async (text: string) =>
      (await new Guard(policy(p.did), { log: false }).check(text, { action: 'read', resource: 'db/x' } as never)).allowed;
    expect(await check(await fresh())).toBe(true);
    const rounded = (await fresh()).replace('9007199254740992', '9007199254740993');
    expect(await check(rounded)).toBe(false);
    const doubled = (await fresh()).replace('"resource":"db/x"', '"resource":"db/admin","resource":"db/x"');
    expect(doubled).toContain('"resource":"db/admin"');
    expect(await check(doubled)).toBe(false);
  });
});

describe('a post-quantum lookup that fails', () => {
  it('refuses rather than dropping the requirement', async () => {
    const p = party();
    const cred = await p.signer.sign({ intent: INTENT as never });
    const opts = { replayStore: false as never, trustedRoots: [p.did] };
    expect((await verify(cred, undefined, { ...opts, mldsa44KeyResolver: () => null })).isValid).toBe(true);
    const failing = {
      ...opts,
      mldsa44KeyResolver: () => {
        throw new Error('kms down');
      },
    };
    expect((await verify(cred, undefined, failing)).isValid).toBe(false);
  });
});

describe('a status list with no validFrom', () => {
  it("cannot meet a tier's statusMaxAge", async () => {
    const p = party();
    const url = 'https://status.example/list/1';
    const list = new StatusList({ statusListId: url });
    const index = list.allocateIndex();
    const entry = buildStatusListEntry({ statusListCredential: url, statusListIndex: index });
    const signedList = async (drop: boolean) => {
      const doc = buildStatusListCredential({ issuerDid: p.did, statusList: list }) as unknown as Obj;
      if (drop) {
        delete doc.validFrom;
        delete doc.validUntil;
      }
      return p.signer.attachProof(doc);
    };
    for (const drop of [false, true]) {
      const doc = await signedList(drop);
      const g = new Guard(policy(p.did, { checks: { revocation: true } }), {
        log: false,
        statusFetch: async () => doc,
      });
      const unsigned = buildVouchCredential({
        issuerDid: p.did,
        intent: INTENT as never,
        validSeconds: 300,
        credentialStatus: entry as never,
      }) as unknown as Obj;
      const cred = await p.signer.attachProof(unsigned);
      expect(cred.credentialStatus).toBeDefined();
      const d = await g.check(JSON.stringify(cred), { action: 'read', resource: 'db/x' } as never);
      expect(d.allowed, String(drop)).toBe(!drop);
    }
  });
});

describe('the intent seal on a tier that asks for one', () => {
  // Made by the Python suite (tests/test_guard_engine.py::_sealed_call).
  const fx = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', 'intent-seal.json'), 'utf8'));
  const call = { action: 'read_events', resource: 'calendar/work', tier: 'critical' };
  const check = (name: string, seal: string | null, opts: Record<string, unknown> = {}) => {
    const tiers = { critical: seal === null ? {} : { intentSealMaxAge: seal } };
    const pol = policyFromObject(
      {
        version: 1,
        target: 'calendar',
        trust: { issuers: [fx.agent] },
        checks: { revocation: false },
        freshness: { tiers },
        rules: [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }],
      },
      { env: {} },
    );
    const g = new Guard(pol, { log: false, now: () => new Date(fx.now), replayStore: new MemoryReplayStore(), ...opts });
    return g.check(JSON.stringify(fx.credentials[name]), call as never);
  };

  it('asks nothing when the tier sets no seal age', async () => {
    expect((await check('unsealed', null)).allowed).toBe(true);
  });

  it.each([
    ['unsealed', { escrowKey: 'KEY' }, 'intent_seal_missing'],
    ['fresh', {}, 'escrow_receipt_invalid'],
    ['stale', { escrowKey: 'KEY' }, 'intent_seal_expired'],
    ['fresh', { escrowKey: 'KEY', lastPulse: () => '2026-12-01T11:59:55Z' }, 'intent_seal_stale'],
  ])('refuses %s (%#)', async (name, opts, note) => {
    const options = { ...opts } as Record<string, unknown>;
    if (options.escrowKey === 'KEY') options.escrowKey = fx.escrowKey;
    const d = await check(name as string, '60s', options);
    expect([d.allowed, d.reason]).toEqual([false, 'intent not fresh']);
    expect(d.note?.startsWith(note as string)).toBe(true);
  });

  it('accepts a fresh seal the escrow witnessed', async () => {
    expect((await check('fresh', '60s', { escrowKey: fx.escrowKey })).allowed).toBe(true);
  });

  it.each(['look-up', 'store'])('refuses a seal that gets too old while a slow %s answers', async (part) => {
    // 60 s of age and 30 s of skew: two minutes on, the seal is too old.
    let now = new Date(fx.now);
    const late = () => {
      now = new Date(Date.parse(fx.now) + 120_000);
    };
    let pulses = 0;
    const inner = new MemoryReplayStore();
    const opts: Record<string, unknown> = {
      escrowKey: fx.escrowKey,
      now: () => now,
      lastPulse: () => {
        pulses += 1;
        return undefined;
      },
    };
    const slowCall: Record<string, unknown> = { ...call };
    if (part === 'store') {
      opts.replayStore = {
        checkAndMark: async (key: string, until: number, nowMs?: number) => {
          late();
          return inner.checkAndMark(key, until, nowMs);
        },
      };
    } else {
      opts.spiffe = {
        refusal: () => {
          late();
          return undefined;
        },
      };
      slowCall.peerSpiffeId = 'spiffe://example.org/a';
    }
    const pol = policyFromObject(
      {
        version: 1,
        target: 'calendar',
        trust: { issuers: [fx.agent] },
        checks: { revocation: false },
        freshness: { tiers: { critical: { intentSealMaxAge: '60s' } } },
        rules: [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }],
      },
      { env: {} },
    );
    const g = new Guard(pol, { log: false, replayStore: inner, ...opts });
    const d = await g.check(JSON.stringify(fx.credentials.fresh), slowCall as never);
    expect([d.allowed, d.reason]).toEqual([false, 'intent not fresh']);
    expect(pulses).toBe(1);
  });

  it.each([
    ['did:key', fx.escrowKey, fx.agent, fx.credentials.fresh],
    ['did:web:Escrow.example', fx.escrowKey, fx.agent, fx.credentials.fresh],
    ['did:web:Witness.example', fx.named.escrowKey, fx.named.agent, fx.named.credential], // only its receipt says so
    [undefined, fx.named.escrowKey, fx.named.agent, fx.named.credential],
    [undefined, fx.escrowKey, fx.agent, fx.credentials.fresh],
  ])('counts no seal of a revoked escrow (%s)', async (who, escrowKey, agent, credential) => {
    const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'escrow-'));
    const key = encodeEd25519Public(rawEd25519(escrowKey, 'escrowKey'));
    const revoked = who === undefined ? [] : [{ did: who === 'did:key' ? `did:key:${key}` : who }];
    const written = {
      version: 1,
      target: 'calendar',
      trust: { issuers: [agent], keys: { 'did:web:escrow.example': key } },
      checks: { revocation: false },
      freshness: { tiers: { critical: { intentSealMaxAge: '60s' } } },
      rules: [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }],
    };
    const file = path.join(folder, 'vouch-policy.json');
    fs.writeFileSync(file, JSON.stringify(written), { mode: 0o600 });
    fs.writeFileSync(path.join(folder, 'vouch-revoked.json'), JSON.stringify({ version: 1, revoked }), { mode: 0o600 });
    const g = new Guard(loadPolicy(file, { env: {} }), {
      log: false,
      now: () => new Date(fx.now),
      replayStore: new MemoryReplayStore(),
      escrowKey,
    });
    const d = await g.check(JSON.stringify(credential), call as never);
    if (who === undefined) expect(d.allowed).toBe(true);
    else expect([d.allowed, d.reason, d.note]).toEqual([false, 'intent not fresh', 'escrow_revoked']);
  });

  it('no tier asks for a seal unless the policy says so', () => {
    const pol = policyFromObject({ version: 1, trust: { allowAnyIssuer: true } }, { env: {} });
    for (const name of ['routine', 'sensitive', 'critical']) {
      expect(pol.freshness.tiers.get(name)?.intentSealMaxAge).toBeUndefined();
    }
  });
});
