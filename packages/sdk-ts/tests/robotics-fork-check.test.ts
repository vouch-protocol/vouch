/**
 * checkNoFork gives the same answers as the pairwise scan, at any size, and
 * matches the shared fork vector every language checks.
 */

import * as fs from 'fs';
import * as path from 'path';

import { checkNoFork } from '../src';

const VECTOR = JSON.parse(
  fs.readFileSync(
    path.join(__dirname, '../../../test-vectors/robotics/fork_vector.json'),
    'utf8'
  )
);

const BASE = Date.UTC(2026, 0, 1);

function iso(offset: number): string {
  return new Date(BASE + offset * 1000).toISOString().replace('.000Z', 'Z');
}

type W = [string, number, number | null];

function emb([body, start, end]: W): Record<string, unknown> {
  const e: Record<string, unknown> = { credentialSubject: { body }, validFrom: iso(start) };
  if (end !== null) e.validUntil = iso(end);
  return e;
}

function pairwise(windows: W[]): { ok: boolean; conflict?: { bodyA: string; bodyB: string } } {
  for (let i = 0; i < windows.length; i++) {
    const [bi, si, ei] = windows[i];
    for (let j = i + 1; j < windows.length; j++) {
      const [bj, sj, ej] = windows[j];
      if (bi === bj) continue;
      const aBeforeB = ei !== null && ei <= sj;
      const bBeforeA = ej !== null && ej <= si;
      if (!(aBeforeB || bBeforeA)) return { ok: false, conflict: { bodyA: bi, bodyB: bj } };
    }
  }
  return { ok: true };
}

describe('checkNoFork', () => {
  it('matches the shared fork vector', () => {
    expect(VECTOR.cases.length).toBeGreaterThan(40);
    for (const c of VECTOR.cases) {
      expect({ name: c.name, ...checkNoFork(c.embodiments) }).toEqual({
        name: c.name,
        ...c.expected,
      });
    }
  });

  it('matches the pairwise scan on random lists', () => {
    let state = 20261204;
    const next = (n: number) => {
      state = (Math.imul(state, 1103515245) + 12345) >>> 0;
      return (state >>> 8) % n;
    };
    for (let round = 0; round < 3000; round++) {
      const bodies = 1 + next(5);
      const windows: W[] = [];
      for (let k = next(15); k > 0; k--) {
        const start = next(41);
        const end = next(100) < 15 ? null : start + next(25) - 4;
        windows.push(['abcde'[next(bodies)], start, end]);
      }
      expect(checkNoFork(windows.map(emb))).toEqual(pairwise(windows));
    }
  });

  it('handles a large list with a late fork quickly', () => {
    const n = 20000;
    const windows: W[] = [];
    for (let i = 0; i < n; i++) windows.push(['body-a', i, n + 5]);
    windows.push(['body-b', n + 4, n + 6]);
    const began = Date.now();
    expect(checkNoFork(windows.map(emb))).toEqual({
      ok: false,
      conflict: { bodyA: 'body-a', bodyB: 'body-b' },
    });
    const clean: W[] = [];
    for (let i = 0; i < n; i++) clean.push([`body-${i}`, i, i + 1 < n ? i + 1 : null]);
    expect(checkNoFork(clean.map(emb))).toEqual({ ok: true });
    expect(Date.now() - began).toBeLessThan(10000);
  });

  it('still refuses malformed entries', () => {
    const good = emb(['a', 0, 10]);
    expect(checkNoFork([good, { validFrom: iso(0) }]).ok).toBe(false);
    expect(checkNoFork([good, { credentialSubject: { body: 'b' } }]).ok).toBe(false);
    expect(checkNoFork([good, { ...emb(['b', 0, null]), validUntil: 'not a time' }]).ok).toBe(
      false
    );
  });
});
