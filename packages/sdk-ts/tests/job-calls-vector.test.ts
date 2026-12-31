/**
 * The shared calls vector (test-vectors/job/calls.json), TypeScript side: the
 * intent a call under a job card signs, the guard's reading of a signed call,
 * the owner's request lines, the look-alike warning and the replica rule all
 * come out as the core gives them in every language. The readCall refusals
 * also come out of `guard.checkCall` with the same reason and detail.
 */
import * as fs from 'fs';
import * as path from 'path';

import { describe, expect, it } from 'vitest';

import { core } from '../src/core';
import { Guard, MemoryReplayStore, policyFromObject } from '../src/index';
import { jobRule } from '../src/job';

type Obj = Record<string, unknown>;

const CALLS = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'job', 'calls.json'), 'utf8'),
) as Record<string, Array<{ request?: Obj; answer?: unknown; refused?: boolean; intents?: Obj[] }>>;

/** One case's request, played through the core's job rules. */
function play(request: Obj): unknown {
  const { fn, ...rest } = request;
  return jobRule(String(fn), rest);
}

describe('the calls vector', () => {
  for (const section of ['callIntent', 'readCall', 'requests', 'lookAlike']) {
    CALLS[section].forEach((c, i) => {
      it(`${section} ${i + 1}`, () => {
        if (c.refused) {
          expect(() => play(c.request as Obj)).toThrow();
        } else {
          expect(play(c.request as Obj)).toEqual(c.answer);
        }
      });
    });
  }

  CALLS.replicaRule.forEach((c, i) => {
    it(`replicaRule ${i + 1}`, () => {
      const answer = JSON.parse(core().grantChainRules(JSON.stringify({ fn: 'replicaRuleBroken', intents: c.intents })));
      expect(answer.ok ?? null).toEqual(c.answer);
    });
  });

  it('a signed call the core cannot read is the same refusal at the guard', async () => {
    const guard = new Guard(
      policyFromObject(
        {
          version: 1,
          target: 'acme-dev',
          trust: { roots: ['did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX'] },
          rules: [{ did: '*', allow: [{ action: 'crm_lookup', resource: 'job:*/*' }] }],
        },
        { env: {} },
      ),
      { replayStore: new MemoryReplayStore(), audit: false, log: false },
    );
    let refusals = 0;
    for (const c of CALLS.readCall) {
      const refusal = (c.answer as { refusal?: { reason: string; detail: string | null } }).refusal;
      if (refusal === undefined) continue;
      refusals += 1;
      const decision = await guard.checkCall((c.request as Obj).request);
      expect(decision.allowed).toBe(false);
      expect(decision.reason).toBe(refusal.reason);
      expect(decision.detail ?? null).toBe(refusal.detail);
    }
    expect(refusals).toBeGreaterThan(0);
  });
});
