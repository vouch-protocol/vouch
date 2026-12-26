/**
 * The guard's last checks against the shared vectors at test-vectors/guard-late,
 * which the Python guard made.
 */
import * as fs from 'fs';
import * as path from 'path';

import { beforeEach, describe, expect, test, vi } from 'vitest';

import { checkAgentCard, type Call } from '../src/guard';
import { expected, makeGuard, seen, type Obj } from './guard-vector-kit';

const vector: Obj = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'guard-late', 'vector.json'), 'utf8'),
);

beforeEach(() => void vi.spyOn(console, 'error').mockImplementation(() => {}));

async function decide(given: Obj): Promise<Obj> {
  const made = makeGuard(given);
  if (given.card !== undefined) {
    const got = await checkAgentCard(made.guard, JSON.parse(given.card), { singleUse: given.singleUse });
    return seen(given, made, got);
  }
  const { peerRead: _looked, ...call } = given.call;
  if (given.can.includes('amount')) call.amount = () => made.answer('amount', 'call');
  return seen(given, made, await made.guard.check(given.credential, call as Call));
}

describe('the last checks of a guard', () => {
  for (const given of vector.cases as Obj[]) {
    // A case some SDKs cannot give says which can, and why.
    if (given.languages && !given.languages.includes('typescript')) {
      test.skip(`${given.name} (${given.why})`, () => {});
      continue;
    }
    test(given.name, async () => expect(await decide(given)).toEqual(expected(given)));
  }
});
