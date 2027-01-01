/**
 * Grant epochs at the guard (tests/test_grant_epochs.py is the reference).
 *
 * A grant records the authority epoch its delegate held when it was issued
 * (`intent.delegateeEpoch`). A guard that knows the delegate's epochs accepts
 * a delegated call only when they are equal, and a refused call marks
 * nothing used.
 */

import * as crypto from 'crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';

import {
  AgentIdentity,
  AuthorityEpochs,
  GRANT_EPOCH_KEY,
  Guard,
  MemoryReplayStore,
  PolicyError,
  encodeEd25519Public,
  grantChain,
  loadPolicy,
  policyFromObject,
  signAuthorityState,
  type AuthoritySource,
} from '../src';
import { ed25519RawPublicKey } from '../src/data-integrity';
import { DETAIL_GRANT_EPOCH } from '../src/guard/engine';
import { type EpochSource, epochsLeftOut, grantEpochRefusal, sourceEpochs } from '../src/guard/epochs';
import { RevokedList } from '../src/policy/revoked';
import { newEd25519KeyPair } from '../src/ed25519-key';

type Obj = Record<string, unknown>;
const TOOL = 'tool-call';
const PAY = { action: 'pay', target: 't' };

interface VectorCase {
  name: string;
  links: Array<{ subject: unknown; intent: unknown }>;
  epochs: Record<string, unknown>;
  source_fails: boolean;
  expected?: string | null;
  expected_code?: string;
}

const vector = JSON.parse(
  readFileSync(resolve(__dirname, '../../../test-vectors/grant-epoch/vector.json'), 'utf8'),
) as { cases: VectorCase[] };

describe('the shared grant-epoch vector', () => {
  test.each(vector.cases.map((c) => [c.name, c] as const))('%s', async (_name, c) => {
    const note = await grantEpochRefusal(
      c.links.map((link) => [link.subject, link.intent] as const),
      (did) => {
        if (c.source_fails) throw new Error('down');
        return Object.prototype.hasOwnProperty.call(c.epochs, did) ? c.epochs[did] : undefined;
      },
    );
    if (c.expected_code !== undefined) expect(note?.split(':')[0]).toBe(c.expected_code);
    else expect(note ?? null).toBe(c.expected ?? null);
  });
});

function authorityKey() {
  const { privateKey, publicKey } = newEd25519KeyPair();
  const did = `did:key:${encodeEd25519Public(ed25519RawPublicKey(publicKey)!)}`;
  return { did, priv: privateKey };
}

async function world() {
  const owner = await AgentIdentity.create(undefined, { persist: false });
  const gov = await AgentIdentity.create(undefined, { persist: false });
  const worker = await AgentIdentity.create(undefined, { persist: false });
  const authority = authorityKey();
  const standing = await owner.sign({
    intent: { ...PAY, resource: TOOL, delegatee: gov.did },
    validSeconds: 3600,
  } as never);
  const epochs = new AuthorityEpochs([authority.did]);
  const iso = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, 'Z');
  const publish = (epoch: number, subject = worker.did, by = authority, into = epochs) =>
    into.publish(
      signAuthorityState(
        {
          issuerDid: by.did,
          credentialId: `urn:uuid:${crypto.randomUUID()}`,
          authorityEpoch: epoch,
          status: 'active',
          validFrom: iso(new Date(Date.now() - 1000)),
          validUntil: iso(new Date(Date.now() + 300_000)),
          subjectDid: subject,
        },
        { privateKey: by.priv, verificationMethod: `${by.did}#key-1` },
      ),
    );
  const task = async (epoch?: unknown) => {
    const intent: Obj = { ...PAY, resource: TOOL, delegatee: worker.did };
    if (epoch !== undefined) intent[GRANT_EPOCH_KEY] = epoch;
    const grant = await gov.sign({ intent, parentCredential: standing, validSeconds: 600 } as never);
    return grantChain(standing as never, grant as never);
  };
  const call = async (chain: unknown, name = 'x') =>
    worker.sign({ intent: { ...PAY, resource: `${TOOL}/${name}` }, parentCredential: chain } as never);
  const guard = (options: Obj = {}, tiers?: Obj) =>
    new Guard(
      policyFromObject(
        {
          version: 1,
          target: 't',
          trust: { roots: [owner.did] },
          checks: { chain: 'required', revocation: false },
          rules: [{ did: '*', allow: [{ action: 'pay', resource: `${TOOL}/**` }] }],
          ...(tiers ? { freshness: { tiers } } : {}),
        },
        { env: {} },
      ),
      { replayStore: new MemoryReplayStore(), ...options },
    );
  const check = (g: Guard, credential: unknown, name = 'x') => g.check(credential, { action: 'pay', resource: `${TOOL}/${name}` });
  return { owner, gov, worker, authority, epochs, publish, task, call, guard, check };
}

describe('grant epochs at the guard', () => {
  test('a guard with nothing live does not check them', async () => {
    const w = await world();
    const g = w.guard();
    expect((await w.check(g, await w.call(await w.task()))).allowed).toBe(true);
  });

  test('epochs given refuses a grant that records none', async () => {
    const w = await world();
    w.publish(0);
    const d = await w.check(w.guard({ epochs: w.epochs }), await w.call(await w.task()));
    expect([d.allowed, d.reason, d.detail, d.note]).toEqual([false, 'authority not fresh', DETAIL_GRANT_EPOCH, 'grant_epoch_missing']);
  });

  test('an authority source that serves epochs turns it on with no opt-out', async () => {
    const w = await world();
    w.publish(0);
    const g = w.guard({ authoritySource: w.epochs.authoritySource });
    expect((await w.check(g, await w.call(await w.task()))).note).toBe('grant_epoch_missing');
    expect((await w.check(g, await w.call(await w.task(0), 'y'), 'y')).allowed).toBe(true);
  });

  test('a source without epoch is used when a tier checks the epoch, and not otherwise', async () => {
    const w = await world();
    const source = (issuer: string) => ({ lastSeenEpoch: issuer === w.worker.did ? 2 : null });
    const tiers = { critical: { authority: { enforceEpoch: true, requireLiveCosign: false } } };
    const on = w.guard({ authoritySource: source }, tiers);
    expect((await w.check(on, await w.call(await w.task(1)))).note).toBe('grant_epoch_stale:grant=1,current=2');
    expect((await w.check(on, await w.call(await w.task(2), 'y'), 'y')).allowed).toBe(true);
    const off = w.guard({ authoritySource: () => ({}) });
    expect((await w.check(off, await w.call(await w.task()))).allowed).toBe(true);
  });

  test('epochs must answer epoch', async () => {
    const w = await world();
    expect(() => w.guard({ epochs: (() => 0) as never })).toThrow(PolicyError);
  });

  test.each([
    [0, undefined],
    [1, 'grant_epoch_ahead:grant=1,current=0'],
    ['0', 'grant_epoch_malformed'],
    [true, 'grant_epoch_malformed'],
    [-1, 'grant_epoch_malformed'],
    [0.5, 'grant_epoch_malformed'],
    [null, 'grant_epoch_malformed'],
    [2 ** 53, 'grant_epoch_malformed'],
  ])('only the known epoch passes: %j', async (recorded, note) => {
    const w = await world();
    w.publish(0);
    const d = await w.check(w.guard({ epochs: w.epochs }), await w.call(await w.task(recorded)));
    expect(d.allowed).toBe(note === undefined);
    expect(d.note).toBe(note);
  });

  test('a cancel ends every older grant, and an old state never reopens it', async () => {
    const w = await world();
    w.publish(0);
    const g = w.guard({ epochs: w.epochs });
    const old = [await w.task(0), await w.task(0)];
    expect((await w.check(g, await w.call(old[0], 'a'), 'a')).allowed).toBe(true);
    expect(w.publish(1)).toBe(1);
    expect(w.publish(0)).toBe(1);
    for (const [i, chain] of old.entries()) {
      const d = await w.check(g, await w.call(chain, `b${i}`), `b${i}`);
      expect(d.note).toBe('grant_epoch_stale:grant=0,current=1');
    }
    expect((await w.check(g, await w.call(await w.task(1), 'c'), 'c')).allowed).toBe(true);
  });

  test('an unknown worker, and a source that cannot answer, are refused', async () => {
    const w = await world();
    expect((await w.check(w.guard({ epochs: w.epochs }), await w.call(await w.task(0)))).note).toBe('authority_epoch_unknown');
    const down = { epoch: () => { throw new TypeError('unreachable'); } };
    expect((await w.check(w.guard({ epochs: down }), await w.call(await w.task(0)))).note).toBe('epoch_source_failed:TypeError');
  });

  test('the epoch cannot be edited after signing', async () => {
    const w = await world();
    w.publish(0);
    const credential = JSON.parse(JSON.stringify(await w.call(await w.task(1)))) as Obj;
    const chain = (credential.credentialSubject as Obj).delegationChain as Obj[];
    (((chain[chain.length - 1].parentCredential as Obj).credentialSubject as Obj).intent as Obj)[GRANT_EPOCH_KEY] = 0;
    const d = await w.check(w.guard({ epochs: w.epochs }), credential);
    expect(d.allowed).toBe(false);
    expect(d.reason).not.toBe('authority not fresh');
  });

  test('a refused ahead call uses nothing and runs once the guard catches up', async () => {
    const w = await world();
    w.publish(0);
    const g = w.guard({ epochs: w.epochs });
    const credential = await w.call(await w.task(1));
    expect((await w.check(g, credential)).note).toBe('grant_epoch_ahead:grant=1,current=0');
    w.publish(1);
    expect((await w.check(g, credential)).allowed).toBe(true);
    expect((await w.check(g, credential)).reason).toBe('credential already used');
  });

  test("a grant is not let in on a revoked authority's word", async () => {
    const w = await world();
    const folder = mkdtempSync(join(tmpdir(), 'epochs-'));
    const file = join(folder, 'vouch-policy.json');
    const text = {
      version: 1,
      target: 't',
      trust: { roots: [w.owner.did] },
      checks: { chain: 'required', revocation: false },
      rules: [{ did: '*', allow: [{ action: 'pay', resource: `${TOOL}/**` }] }],
    };
    writeFileSync(file, JSON.stringify(text), { mode: 0o600 });
    const revoke = (...dids: string[]) =>
      writeFileSync(join(folder, 'vouch-revoked.json'), JSON.stringify({ version: 1, revoked: dids.map((did) => ({ did })) }), {
        mode: 0o600,
      });
    revoke();
    const guards = [{ epochs: w.epochs }, { authoritySource: w.epochs.authoritySource }].map(
      (given) => new Guard(loadPolicy(file, { env: {} }), { replayStore: new MemoryReplayStore(), ...given }),
    );
    w.publish(5);
    const chain = await w.task(5);
    const ask = async () => {
      const notes: unknown[] = [];
      for (const g of guards) {
        const d = await w.check(g, await w.call(chain));
        notes.push(d.allowed ? 'allowed' : d.note);
      }
      return notes;
    };
    expect(await ask()).toEqual(['allowed', 'allowed']);
    revoke(w.authority.did);
    expect(await ask()).toEqual(['authority_epoch_unknown', 'authority_epoch_unknown']);
    revoke('did:web:x.example');
    expect(await ask()).toEqual(['allowed', 'allowed']);
    // The highest epoch is the highest that counts.
    expect(epochsLeftOut().run((did) => did === w.authority.did, () => w.epochs.epoch(w.worker.did))).toBeUndefined();
    expect(w.epochs.epoch(w.worker.did)).toBe(5);

    // The list is read once for a call: never half of one reading and half of
    // another while it is written again.
    const real = RevokedList.prototype.text;
    let reads = 0;
    const spy = vi.spyOn(RevokedList.prototype, 'text').mockImplementation(function (this: RevokedList) {
      return reads++ ? '' : real.call(this);
    });
    expect((await w.check(guards[1], await w.call(chain))).allowed).toBe(true);
    expect(reads).toBe(1);
    spy.mockRestore();

    // A source that learns of epochs elsewhere too is asked as it is.
    class Shared extends AuthorityEpochs {
      override epoch(did: string): number {
        return Math.max(super.epoch(did) ?? 0, 7);
      }
    }
    const shared = new Shared({ [w.authority.did]: w.authority.did });
    expect(shared.authoritySource.epoch(w.worker.did)).toBe(7);
    for (const given of [{ epochs: shared }, { authoritySource: shared.authoritySource }]) {
      const guard = new Guard(loadPolicy(file, { env: {} }), { replayStore: new MemoryReplayStore(), ...given });
      expect((await w.check(guard, await w.call(chain))).note).toBe('grant_epoch_stale:grant=5,current=7');
    }

    // A stopped authority does not count inside a source of your own either:
    // one that asks the epochs and adds to the answer, or a subclass.
    class Own extends AuthorityEpochs {
      override epoch(did: string): number {
        return Math.max(super.epoch(did) ?? 0, 1);
      }
    }
    const other = authorityKey();
    const both = [w.authority.did, other.did];
    const [plain, own] = [new AuthorityEpochs(both), new Own(both)];
    for (const one of [plain, own]) {
      w.publish(5, w.worker.did, w.authority, one);
      w.publish(3, w.worker.did, other, one);
    }
    const asksIt: AuthoritySource = async (issuer, livePass) => {
      await new Promise((done) => setTimeout(done, 1));
      return { ...(await plain.authoritySource(issuer, livePass)), liveCosignOk: true };
    };
    // One that asks only when somebody waits for its answer.
    const lazy = {
      epoch: (did: string) => ({ then: (done: (epoch?: number) => void) => done(plain.epoch(did)) }),
    } as unknown as EpochSource;
    const sources = [
      { epochs: plain },
      { epochs: lazy },
      { authoritySource: plain.authoritySource },
      { epochs: sourceEpochs(asksIt) },
      { epochs: own },
      { authoritySource: own.authoritySource },
    ];
    const third = await w.task(3);
    for (const given of sources) {
      const guard = new Guard(loadPolicy(file, { env: {} }), { replayStore: new MemoryReplayStore(), ...given });
      const note = async (grant: unknown) => {
        const d = await w.check(guard, await w.call(grant));
        return d.allowed ? 'allowed' : d.note;
      };
      revoke();
      expect([await note(chain), await note(third)]).toEqual(['allowed', 'grant_epoch_stale:grant=3,current=5']);
      revoke(w.authority.did);
      expect([await note(chain), await note(third)]).toEqual(['grant_epoch_ahead:grant=5,current=3', 'allowed']);
    }
    expect(plain.epoch(w.worker.did)).toBe(5); // only while that guard asks

    // It holds for one question of one guard: not for a guard inside a source,
    // which goes by its own list, nor for work that a source leaves running.
    const inner = w.guard({ epochs: plain });
    let later: Promise<unknown> | undefined;
    const inside: unknown[] = [];
    const busy = {
      epoch: async (did: string) => {
        later = new Promise((done) => setTimeout(() => done(plain.epoch(did)), 20));
        inside.push((await w.check(inner, await w.call(chain))).allowed);
        return plain.epoch(did);
      },
    };
    const outer = new Guard(loadPolicy(file, { env: {} }), { replayStore: new MemoryReplayStore(), epochs: busy });
    expect((await w.check(outer, await w.call(third))).allowed).toBe(true);
    expect([inside, await later]).toEqual([[true], 5]);
    revoke('did:web:x.example');

    // And one that is only a function can leave an authority out.
    const said = { [w.authority.did]: 5, 'did:web:other.example': 3 };
    const mine = (isRevoked: (did: string) => boolean = () => false): AuthoritySource =>
      Object.assign(
        () => ({ lastSeenEpoch: Math.max(...Object.entries(said).map(([by, epoch]) => (isRevoked(by) ? 0 : epoch))) }),
        { withoutRevoked: mine },
      );
    const guard = new Guard(loadPolicy(file, { env: {} }), {
      replayStore: new MemoryReplayStore(),
      epochs: sourceEpochs(mine()),
    });
    expect((await w.check(guard, await w.call(chain))).allowed).toBe(true);
    revoke(w.authority.did);
    expect((await w.check(guard, await w.call(chain))).note).toBe('grant_epoch_ahead:grant=5,current=3');
  });

  test('with no store for a question, a source that answers at once is still filtered', () => {
    const key = Symbol.for('vouch-protocol.epochs-left-out');
    const kept = epochsLeftOut();
    const found = vi.spyOn(process as never, 'getBuiltinModule' as never).mockImplementation((() => ({})) as never);
    delete (globalThis as Record<symbol, unknown>)[key];
    try {
      const store = epochsLeftOut();
      const [one, two] = [() => true, () => false];
      expect(store).not.toBe(kept);
      expect(store.run(one, () => [store.getStore(), store.run(two, () => store.getStore()), store.getStore()])).toEqual([one, two, one]);
      expect(() => store.run(one, () => { throw new Error('x'); })).toThrow('x');
      expect(store.getStore()).toBeUndefined();
    } finally {
      found.mockRestore();
      (globalThis as Record<symbol, unknown>)[key] = kept;
    }
  });

  test('the reference source refuses an untrusted state and answers the guard', async () => {
    const w = await world();
    expect(w.publish(2)).toBe(2);
    expect(w.epochs.epoch(w.worker.did)).toBe(2);
    expect(w.epochs.epoch(w.owner.did)).toBeUndefined();
    const stranger = authorityKey();
    expect(() =>
      w.epochs.publish(
        signAuthorityState(
          {
            issuerDid: stranger.did,
            credentialId: `urn:uuid:${crypto.randomUUID()}`,
            authorityEpoch: 9,
            status: 'active',
            validFrom: new Date(Date.now() - 1000).toISOString().replace(/\.\d{3}Z$/, 'Z'),
            validUntil: new Date(Date.now() + 300_000).toISOString().replace(/\.\d{3}Z$/, 'Z'),
            subjectDid: w.worker.did,
          },
          { privateKey: stranger.priv, verificationMethod: `${stranger.did}#key-1` },
        ),
      ),
    ).toThrow();
    expect(w.epochs.epoch(w.worker.did)).toBe(2);
    expect(() => new AuthorityEpochs([])).toThrow();
    // However the keys are given, the guard gets them as it reads them.
    const raw = Buffer.from(ed25519RawPublicKey(crypto.createPublicKey(stranger.priv))!);
    for (const trusted of [[stranger.did], { [stranger.did]: raw }, { [stranger.did]: crypto.createPublicKey(stranger.priv) }]) {
      const facts = await new AuthorityEpochs(trusted as never).authoritySource(w.worker.did, undefined);
      expect(facts.trustedAuthorities).toEqual({ [stranger.did]: raw.toString('base64') });
    }
  });
});
