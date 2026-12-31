/**
 * The clock jumps ahead, entries are dropped, and it is set back. The store
 * cannot say what was used before, so it does not guess.
 */
import * as crypto from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { AgentIdentity, MemoryReplayStore, ReplayStoreError, Verifier } from '../src/index';

const key = (name: string) => crypto.createHash('sha256').update(name).digest('hex');
const MINUTE = 60_000;
const NOW = Date.parse('2026-12-04T10:00:00Z');
const END = NOW + 5 * MINUTE;
const AHEAD = NOW + 120 * MINUTE;

describe('the memory replay store when the clock is set back', () => {
  it('does not guess', () => {
    const store = new MemoryReplayStore({ maxEntries: 1 });
    expect(store.checkAndMark(key('used'), END, NOW)).toBe(true);
    expect(store.checkAndMark(key('ahead'), AHEAD + MINUTE, AHEAD)).toBe(true);
    for (const moment of [NOW, NOW + 10_000, END - 1]) {
      expect(() => store.checkAndMark(key('used'), END, moment)).toThrow(ReplayStoreError);
      expect(() => store.checkAndMark(key('new'), END + MINUTE, moment)).toThrow(/clock/);
    }
    // What it still holds, it knows.
    expect(store.checkAndMark(key('ahead'), AHEAD + MINUTE, NOW)).toBe(false);
  });

  it('can say again once every entry it dropped has ended', () => {
    const store = new MemoryReplayStore({ maxEntries: 2 });
    store.checkAndMark(key('used'), END, NOW);
    store.checkAndMark(key('soon'), NOW + MINUTE, NOW);
    expect(store.checkAndMark(key('ahead'), AHEAD + MINUTE, AHEAD)).toBe(true);
    expect(store.size).toBe(1);
    expect(() => store.checkAndMark(key('new'), END + MINUTE, END - 1)).toThrow(/clock/);
    expect(store.checkAndMark(key('new'), END + MINUTE, END)).toBe(true);
    expect(store.checkAndMark(key('new'), END + MINUTE, END)).toBe(false);
  });

  it('is not troubled by a clock that is set back a little', () => {
    // It is full, and two entries have ended. It drops the one that ended long
    // ago, so a check that began a moment ago still gets its answer.
    const store = new MemoryReplayStore({ maxEntries: 2 });
    store.checkAndMark(key('long ago'), NOW + MINUTE, NOW);
    store.checkAndMark(key('just now'), END, NOW);
    expect(store.checkAndMark(key('third'), AHEAD, END + 10_000)).toBe(true);
    expect(store.checkAndMark(key('just now'), END, END - 1)).toBe(false);
    expect(store.checkAndMark(key('third'), AHEAD, END - 1)).toBe(false);
  });

  it('keeps a credential shown after its end, so the next one is not stopped', () => {
    const store = new MemoryReplayStore();
    expect(store.checkAndMark(key('a'), NOW - 1000, NOW)).toBe(true);
    expect(store.checkAndMark(key('b'), NOW + 5 * MINUTE, NOW - 2000)).toBe(true);
    expect(store.checkAndMark(key('a'), NOW - 1000, NOW - 2000)).toBe(false);
  });

  it('is not stopped by a check at another time', () => {
    // A full store checked at a moment far ahead drops nothing its own clock
    // still holds: it refuses instead, and the live entries stay.
    const store = new MemoryReplayStore({ maxEntries: 1, now: () => NOW });
    expect(store.checkAndMark(key('live'), NOW + 60 * MINUTE, NOW)).toBe(true);
    const tomorrow = NOW + 24 * 60 * MINUTE;
    expect(() => store.checkAndMark(key('future'), tomorrow + MINUTE, tomorrow)).toThrow(/full/);
    expect(store.checkAndMark(key('live'), NOW + 60 * MINUTE, NOW + 1000)).toBe(false);
    expect(store.checkAndMark(key('live'), NOW + 60 * MINUTE)).toBe(false);
  });

  it('keeps an entry that is shown after its end until the later end', () => {
    const store = new MemoryReplayStore();
    store.checkAndMark(key('used'), END, NOW);
    store.checkAndMark(key('used'), END - MINUTE, END + 1);
    expect(store.checkAndMark(key('used'), END, END - 1)).toBe(false);
  });

  it('has the verifier refuse a used credential', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const real = Math.floor(Date.now() / 1000) * 1000;
    // The computer's clock jumps ahead with the verifier's, and is set back.
    const store = new MemoryReplayStore({ maxEntries: 2, now: () => real + 120 * MINUTE });
    const intent = { action: 'read', target: 'files', resource: 'r' };
    const used = await agent.sign({ intent, validSeconds: 300 } as never);
    const ahead = await agent.sign({ intent, validSeconds: 300, validFrom: new Date(real + 120 * MINUTE) } as never);
    const check = (credential: unknown, now: number) =>
      Verifier.verify(credential as never, undefined, 30, {
        now: new Date(now),
        replayStore: store,
        requirePinnedDidKey: false,
        allowDidResolution: false,
      } as never);
    expect((await check(used, real + 1000)).valid).toBe(true);
    store.checkAndMark(key('another'), real + MINUTE, real);
    expect((await check(ahead, real + 120 * MINUTE + 1000)).valid).toBe(true);
    const again = await check(used, real + 5000);
    expect([again.valid, again.reason]).toEqual([false, 'the replay store could not answer']);
  });
});
