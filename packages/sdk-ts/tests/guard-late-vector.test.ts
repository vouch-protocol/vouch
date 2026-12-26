/**
 * The guard's last checks against the shared vectors at test-vectors/guard-late,
 * which the Python guard made. This SDK checks the workspace so far.
 */
import * as fs from 'fs';
import * as path from 'path';

import { beforeEach, describe, expect, test, vi } from 'vitest';

import { Guard, type Call, type Decision } from '../src/guard';
import { helpFor } from '../src/help';
import { parsePolicyText, policyFromObject } from '../src/policy';
import { SpiffeBindings } from '../src/spiffe';

type Obj = Record<string, any>;

const vector: Obj = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'guard-late', 'vector.json'), 'utf8'),
);

beforeEach(() => void vi.spyOn(console, 'error').mockImplementation(() => {}));

/** Why a case is left out here, or undefined when it is run. */
function leftOut(given: Obj): string | undefined {
  if (given.languages && !given.languages.includes('typescript')) return given.why;
  if (given.card !== undefined) return 'this SDK does not check agent cards yet';
  if (given.can.includes('registry')) return 'this SDK asks no DID revocation registry yet';
  if (given.can.includes('amount')) return 'this SDK takes the amount with the call, and does not ask for it later';
  return undefined;
}

function guardFor(given: Obj, asked: Obj, marked: string[], log: (line: string, d: Decision) => void): Guard {
  const { document, problems } = parsePolicyText(Buffer.from(given.policy, 'utf8'), '<vector>');
  const answer = (kind: string, name: string): any => {
    asked[kind] = [...(asked[kind] ?? []), name];
    const found = given.answers[kind]?.[name];
    if (!found) throw new Error(`${name} could not be fetched`);
    return structuredClone(found);
  };
  const { bindings, trustDomains, acceptPresented, clockSkewSeconds } = given.workspace ?? {};
  return new Guard(policyFromObject(document, { source: '<vector>', env: {}, problems }), {
    now: () => new Date(given.now),
    log,
    replayStore: {
      checkAndMark(key: string): boolean {
        marked.push(key);
        return given.store === 'first';
      },
    },
    didFetch: async (url: string) => answer('documents', `did:web:${new URL(url).host}`),
    statusFetch: async (url: string) => answer('statusLists', url),
    ...(given.workspace && {
      spiffe: new SpiffeBindings(bindings, {
        trustDomains: trustDomains ?? undefined,
        acceptPresented,
        clockSkewSeconds,
      }),
    }),
  });
}

async function decide(given: Obj): Promise<Obj> {
  const asked: Obj = {};
  const marked: string[] = [];
  const lines: string[] = [];
  const { peerRead: _looked, ...call } = given.call;
  const guard = guardFor(given, asked, marked, (line) => lines.push(line));
  const got = await guard.check(given.credential, call as Call);
  // The help is not in the vector: it comes from the shared table.
  expect(got.help ?? null, `${given.name}: help`).toBe(got.allowed ? null : (helpFor(got.reason, got.detail) ?? null));
  return {
    decision: {
      allowed: got.allowed,
      reason: got.reason ?? null,
      detail: got.detail ?? null,
      issuer: got.issuer ?? null,
      ruleId: got.ruleId ?? null,
      iss: (got.passport as Obj | undefined)?.iss ?? null,
      ...(given.freeNote ? {} : { note: got.note ?? null, log: lines.join('\n') }),
    },
    asked,
    marked,
  };
}

describe('the last checks of a guard', () => {
  for (const given of vector.cases as Obj[]) {
    const why = leftOut(given);
    if (why !== undefined) {
      test.skip(`${given.name} (${why})`, () => {});
      continue;
    }
    test(given.name, async () => {
      const { allowed, reason, detail, issuer, ruleId, passport, note, log } = given.expect;
      const words = given.freeNote ? {} : { note, log };
      expect(await decide(given)).toEqual({
        decision: { allowed, reason, detail, issuer, ruleId, iss: passport?.iss ?? null, ...words },
        asked: given.asked,
        marked: given.replay ? [given.replay.key] : [],
      });
    });
  }
});
