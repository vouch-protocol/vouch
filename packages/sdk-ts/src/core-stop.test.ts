/**
 * A call into the core that breaks off mid-way (the engine's stack runs out
 * inside it) stops the core for the rest of the process: its memory may be
 * inconsistent, so no later call is trusted with it.
 */

import { describe, expect, it } from 'vitest';

import { core } from './core';

describe('core instance after a call breaks off', () => {
  it('refuses every later call', () => {
    const deep = `{"op":"keyFrom","key":${'['.repeat(500)}1${']'.repeat(500)}}`;
    expect(core().canonicalize('{"b":1,"a":2}')).toBe('{"a":2,"b":1}');
    // Use up more and more of the stack before a deep call, until a call
    // runs out of stack inside the core.
    const within = (n: number): void => {
      if (n > 0) return within(n - 1);
      try {
        core().proofRules(deep);
      } catch {
        // a refusal, or the stack running out
      }
    };
    let stopped = false;
    for (let n = 0; n < 400_000 && !stopped; n += 200) {
      try {
        within(n);
      } catch {
        // the stack ran out before the core was reached
      }
      try {
        core().canonicalize('{}');
      } catch (e) {
        stopped = /core stopped/.test(String((e as Error).message));
      }
    }
    expect(stopped).toBe(true);
    expect(() => core().canonicalize('{}')).toThrow(/core stopped after an earlier call broke off/);
  });
});
