/**
 * Segmented verification of long robotics logs and embodiment histories,
 * and the operator's input limits for the log checks. Runs the shared
 * vector (test-vectors/robotics/segment_vector.json) through the core's
 * segment entry points, and checks the streaming helpers give the whole-log
 * verdict.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import {
  BlackBoxLog,
  ForkSegmentChecker,
  LogSegmentVerifier,
  PerceptionLog,
  SafetyEventLog,
  Signer,
  buildBlackboxHead,
  checkNoFork,
  checkNoForkStream,
  generateIdentity,
  policyFromObject,
  verifyBlackboxChain,
  verifyChainAgainstHead,
  verifyLogStream,
  verifySafetyLog,
} from '../src';
import { roboticsCall } from '../src/core';
import { kd } from './robotics-test-keys';
import { useRealPostQuantumDefaults } from './pq-defaults-helper';

type Obj = Record<string, any>;

// This harness runs with the package's real post-quantum defaults. Its signed
// head is signed with an Ed25519 key alone, so that test opts out itself.
useRealPostQuantumDefaults();
const OPT_OUT = { requirePostQuantum: false } as const;

const vector = JSON.parse(
  fs.readFileSync(path.join(__dirname, '../../../test-vectors/robotics/segment_vector.json'), 'utf8')
) as { cases: Obj[] };
const TS = '2026-01-01T00:00:00Z';

describe('segment vector', () => {
  for (const c of vector.cases) {
    it(c.name, () => {
      const log = c.kind === 'log';
      let state: Obj | null = null;
      const all: Obj[] = [];
      (c.segments as Obj[][]).forEach((seg, k) => {
        all.push(...seg);
        if (c.tamper && c.tamper.before === k && state) state = { ...state, ...c.tamper.set };
        const req: Obj = log ? { entries: seg } : { embodiments: seg };
        if (state) req.state = state;
        if (c.stateKey && (c.dropKeyBefore === undefined || k < c.dropKeyBefore)) req.stateKey = c.stateKey;
        const out = roboticsCall<Obj>(log ? 'verify_log_segment' : 'check_no_fork_segment', req);
        const exp = c.expected[k];
        expect(out.ok).toBe(exp.ok);
        expect(out.reason).toEqual(exp.reason);
        if (!log) expect(out.conflict).toEqual(exp.conflict);
        if ('state' in exp) {
          expect(out.state).toBeNull();
        } else {
          for (const f of log ? ['nextSeq', 'lastHash', 'check'] : ['count', 'digest', 'check']) {
            expect(out.state[f]).toEqual(exp[f]);
          }
        }
        state = out.state;
      });
      if (c.finish) {
        const req: Obj = { state, head: c.finish.head, count: c.finish.count };
        if (c.stateKey) req.stateKey = c.stateKey;
        expect(roboticsCall('finish_log_segments', req)).toEqual(c.finish.expected);
      }
      if (c.whole) {
        if (log) {
          const w = verifySafetyLog(all);
          expect(w.ok).toBe(c.whole.ok);
          expect(w.reason ?? null).toEqual(c.whole.reason);
        } else {
          const w = checkNoFork(all);
          expect(w.ok).toBe(c.whole.ok);
          expect(w.conflict ?? null).toEqual(c.whole.conflict);
        }
        expect(c.expected[c.expected.length - 1].ok).toBe(c.whole.ok);
      }
    });
  }
});

/** A small deterministic generator, so a failure reproduces. */
function rng(seed: number): (n: number) => number {
  let s = seed >>> 0;
  return (n: number) => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return n <= 0 ? 0 : s % n;
  };
}

function cutsOf(n: number, r: (n: number) => number): Array<[number, number]> {
  const pts = new Set([0, n]);
  for (let i = r(5); i > 0; i--) pts.add(r(n + 1));
  const s = [...pts].sort((a, b) => a - b);
  const out: Array<[number, number]> = [];
  for (let i = 0; i + 1 < s.length; i++) out.push([s[i], s[i + 1]]);
  return out.length ? out : [[0, 0]];
}

describe('segmented checks equal whole checks', () => {
  it('for random logs cut at random points', () => {
    const r = rng(20261204);
    for (let round = 0; round < 80; round++) {
      const log = new SafetyEventLog();
      const n = r(25);
      for (let i = 0; i < n; i++) log.append('incident', { severity: 'low', details: { i }, timestamp: TS });
      const entries = log.entries() as Obj[];
      if (entries.length) {
        const i = r(entries.length);
        const kind = r(5);
        if (kind === 1) entries[i].timestamp = '2030-01-01T00:00:00Z';
        if (kind === 2) entries.splice(i, 1);
        if (kind === 3) entries[i].prevHash = 'zbroken';
      }
      const whole = verifySafetyLog(entries);
      const v = new LogSegmentVerifier();
      for (const [a, b] of cutsOf(entries.length, r)) v.feed(entries.slice(a, b));
      expect(v.verdict).toEqual(whole);
      const head = log.head();
      expect(v.finish(head, n)).toEqual(verifyChainAgainstHead(entries, head, n));
    }
  });

  it('for random histories cut at random points', () => {
    const r = rng(7);
    const t = (s: number) => new Date(Date.UTC(2026, 0, 1, 0, 0, s)).toISOString().replace('.000Z', 'Z');
    let forks = 0;
    for (let round = 0; round < 200; round++) {
      const starts = Array.from({ length: r(12) }, () => r(60)).sort((a, b) => a - b);
      const h = starts.map((s) => {
        const e: Obj = { credentialSubject: { body: 'abc'[r(3)] }, validFrom: t(s) };
        const k = r(8);
        if (k === 1) e.validUntil = t(s);
        else if (k === 2) e.validUntil = t(s - 1 - r(5));
        else if (k > 2) e.validUntil = t(s + 1 + r(20));
        return e;
      });
      const whole = checkNoFork(h);
      const c = new ForkSegmentChecker();
      for (const [a, b] of cutsOf(h.length, r)) c.feed(h.slice(a, b));
      expect(c.verdict.ok).toBe(whole.ok);
      expect(c.verdict.conflict).toEqual(whole.conflict);
      if (whole.conflict) forks++;
    }
    expect(forks).toBeGreaterThan(20);
  });
});

describe('adversarial segments', () => {
  const log = new SafetyEventLog();
  for (let i = 0; i < 30; i++) log.append('near_miss', { details: { i }, timestamp: TS });
  const entries = log.entries() as Obj[];

  it('refuses reordered and dropped segments and a broken link', () => {
    const v = new LogSegmentVerifier();
    v.feed(entries.slice(0, 10));
    expect(v.feed(entries.slice(20))).toEqual({ ok: false, reason: 'entry 10 seq mismatch' });
    const short = new LogSegmentVerifier();
    short.feed(entries.slice(0, 20));
    expect(short.finish(log.head(), 30).ok).toBe(false);
    const broken = entries.map((e) => ({ ...e }));
    broken[20].prevHash = broken[18].entryHash;
    const b = new LogSegmentVerifier();
    b.feed(broken.slice(0, 20));
    expect(b.feed(broken.slice(20))).toEqual({ ok: false, reason: 'entry 20 prevHash does not link' });
  });

  it('refuses a tampered state', () => {
    const v = new LogSegmentVerifier();
    v.feed(entries.slice(0, 5));
    const forged = { ...v.state, nextSeq: 15, lastHash: entries[14].entryHash };
    const r = new LogSegmentVerifier({ state: forged }).feed(entries.slice(15));
    expect(r.ok).toBe(false);
    expect(r.reason).toMatch(/segment state was changed/);
    const key = crypto.randomBytes(32);
    const keyed = new LogSegmentVerifier({ stateKey: key });
    keyed.feed(entries.slice(0, 5));
    expect(new LogSegmentVerifier({ state: keyed.state! }).feed(entries.slice(5)).ok).toBe(false);
    expect(new LogSegmentVerifier({ state: keyed.state!, stateKey: key }).feed(entries.slice(5))).toEqual({ ok: true });
  });

  it('finds a fork across a segment boundary and refuses a hidden one', () => {
    const e = (body: string, s: number, u?: number): Obj => ({
      credentialSubject: { body },
      validFrom: `2026-01-01T00:00:${String(s).padStart(2, '0')}Z`,
      ...(u === undefined ? {} : { validUntil: `2026-01-01T00:00:${String(u).padStart(2, '0')}Z` }),
    });
    const h = [e('a', 0, 50), e('a', 5, 10), e('b', 30, 40), e('c', 55)];
    const c = new ForkSegmentChecker();
    c.feed(h.slice(0, 2));
    expect(c.feed(h.slice(2))).toMatchObject({ ok: false, conflict: { bodyA: 'a', bodyB: 'b' } });
    const hidden = new ForkSegmentChecker({ state: { ...c.state, conflict: null } });
    expect(hidden.feed([]).ok).toBe(false);
  });
});

describe('streaming helpers', () => {
  it('read a JSON Lines file and an iterator', async () => {
    const log = new PerceptionLog();
    for (let i = 0; i < 33; i++) log.record({ sensorId: 'cam0', modality: 'camera', frame: Buffer.from(`f${i}`), timestamp: TS });
    const entries = log.entries();
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-seg-'));
    const file = path.join(dir, 'perception.jsonl');
    fs.writeFileSync(file, entries.map((x) => JSON.stringify(x)).join('\n') + '\n\n');
    expect(await verifyLogStream(file, { segmentSize: 5, head: log.head(), count: 33 })).toEqual({ ok: true });
    expect((await verifyLogStream(file, { segmentSize: 5, head: log.head(), count: 34 })).ok).toBe(false);
    expect(await verifyLogStream(entries, { segmentSize: 100 })).toEqual({ ok: true });
    fs.writeFileSync(path.join(dir, 'bad.jsonl'), '{nope\n');
    expect((await verifyLogStream(path.join(dir, 'bad.jsonl'))).ok).toBe(false);
    const forkFile = path.join(dir, 'embodiments.jsonl');
    const hist = [
      { credentialSubject: { body: 'a' }, validFrom: '2026-01-01T00:00:00Z', validUntil: '2026-01-01T00:01:00Z' },
      { credentialSubject: { body: 'b' }, validFrom: '2026-01-01T00:00:30Z' },
    ];
    fs.writeFileSync(forkFile, hist.map((x) => JSON.stringify(x)).join('\n'));
    const f = await checkNoForkStream(forkFile, { segmentSize: 1 });
    expect(f.ok).toBe(false);
    expect(f.conflict).toEqual(checkNoFork(hist).conflict);
    expect(f.count).toBe(2);
    expect((await checkNoForkStream([])).ok).toBe(true);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('finish a black-box log against its signed head', async () => {
    const keys = await generateIdentity('robot.example.com');
    const robot = new Signer({ privateKey: keys.privateKeyJwk, did: 'did:web:robot.example.com' });
    const pub = crypto.createPublicKey({ key: JSON.parse(keys.publicKeyJwk) as crypto.JsonWebKey, format: 'jwk' });
    const log = new BlackBoxLog(crypto.randomBytes(32));
    for (let i = 0; i < 20; i++) log.append('tick', { i }, { timestamp: TS });
    const head = await buildBlackboxHead(robot, { head: log.head(), entryCount: 20, validFrom: new Date('2026-01-01T00:00:00Z'), postQuantum: false });
    expect(verifyBlackboxChain(log.entries()).ok).toBe(true);
    const ok = await verifyLogStream(log.entries(), { segmentSize: 6, headCredential: head, robotKeys: kd(head, pub), ...OPT_OUT });
    expect(ok).toEqual({ ok: true });
    const short = await verifyLogStream(log.entries().slice(0, 15), { segmentSize: 6, headCredential: head, robotKeys: kd(head, pub), ...OPT_OUT });
    expect(short.ok).toBe(false);
  });
});

describe('operator limits', () => {
  it('load from the policy and reach the core', () => {
    const p = policyFromObject({ version: 1, robotics: { maxInputBytes: 256 * 1024 * 1024, maxItems: 2_000_000 } });
    expect(p.robotics).toEqual({ maxInputBytes: 256 * 1024 * 1024, maxItems: 2_000_000 });
    expect(policyFromObject({ version: 1 }).robotics).toEqual({ maxInputBytes: 64 * 1024 * 1024, maxItems: 1_000_000 });
    expect(() => policyFromObject({ version: 1, robotics: { maxItems: 50_000_001 } })).toThrow(/hard ceiling of 50000000 items/);
    const many = new Array(1_000_001).fill(0);
    expect(verifySafetyLog(many).reason).toMatch(/a list holds more than 1000000 items/);
    expect(verifySafetyLog(many, undefined, { limits: p })).toEqual({ ok: false, reason: 'entry 0 is not an object' });
  });

  it('keep the lower WASM ceiling and say why', () => {
    const p = policyFromObject({ version: 1, robotics: { maxInputBytes: 1024 * 1024 * 1024 } });
    const r = verifySafetyLog([], undefined, { limits: p });
    expect(r.ok).toBe(false);
    expect(r.reason).toMatch(/WASM ceiling of 268435456 bytes/);
    expect(r.reason).toMatch(/4 GiB/);
    expect(verifySafetyLog([], undefined, { limits: { maxInputBytes: 256 * 1024 * 1024, maxItems: 5_000_000 } })).toEqual({ ok: true });
  });
});
