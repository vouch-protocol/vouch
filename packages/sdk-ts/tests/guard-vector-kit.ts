/** What the vector tests of the guard's extras share: a host that answers as a case says. */
import { expect } from 'vitest';

import { Guard, type Decision, type GuardOptions } from '../src/guard';
import { helpFor } from '../src/help';
import { parsePolicyText, policyFromObject } from '../src/policy';
import { SpiffeBindings } from '../src/spiffe';

export type Obj = Record<string, any>;

export interface Made {
  guard: Guard;
  asked: Obj;
  marked: string[];
  lines: string[];
  /** The answer a case has for one thing, written down as asked for. */
  answer: (kind: string, name: string) => any;
}

/** The did:web whose document is at a URL. */
function didAt(url: string): string {
  const { host, pathname } = new URL(url);
  const path = pathname === '/.well-known/did.json' ? [] : pathname.slice(1, -'/did.json'.length).split('/');
  return ['did:web', host.replace(':', '%3A'), ...path].join(':');
}

export function makeGuard(given: Obj): Made {
  const asked: Obj = {};
  const marked: string[] = [];
  const lines: string[] = [];
  const answer = (kind: string, name: string): any => {
    asked[kind] ??= [];
    if (!asked[kind].includes(name)) asked[kind].push(name);
    const found = given.answers?.[kind]?.[name];
    if (found === undefined || found === null) throw new Error(`${name} could not be fetched`);
    return structuredClone(found);
  };
  const can: string[] = given.can ?? [];
  const { document, problems } = parsePolicyText(Buffer.from(given.policy, 'utf8'), '<vector>');
  const { bindings, trustDomains, acceptPresented, clockSkewSeconds } = given.workspace ?? {};
  const options: GuardOptions = {
    now: () => new Date(given.now),
    log: (line) => lines.push(line),
    replayStore: {
      checkAndMark(key: string): boolean {
        marked.push(key);
        if (given.store === 'error') throw new Error('the replay store did not answer');
        return (given.store ?? 'first') === 'first';
      },
    },
    didFetch: async (url: string) => answer('documents', didAt(url)),
    statusFetch: async (url: string) => answer('statusLists', url),
    ...(can.includes('epochs') && { epochs: { epoch: (did: string) => answer('epochs', did).epoch } }),
    ...(can.includes('registry') && { revocationRegistry: { isRevoked: (did: string) => answer('registry', did) } }),
    ...(given.workspace && {
      spiffe: new SpiffeBindings(bindings, {
        trustDomains: trustDomains ?? undefined,
        acceptPresented,
        clockSkewSeconds,
      }),
    }),
  };
  const guard = new Guard(policyFromObject(document, { source: '<vector>', env: {}, problems }), options);
  if (typeof given.revokedList === 'string') {
    (guard as unknown as { revokedList: object }).revokedList = { text: () => given.revokedList };
  }
  return { guard, asked, marked, lines, answer };
}

/** The decision, what was asked for and what was marked, as `expected` wants them. */
export function seen(given: Obj, made: Made, got: Decision): Obj {
  // The help is not in the vector: it comes from the shared table, picked by
  // the check that failed (helpCase) and the signed time when it holds.
  const { helpCase, helpTime } = got as Decision & { helpCase?: string; helpTime?: string };
  expect(got.help ?? null, `${given.name}: help`).toBe(
    got.allowed ? null : (helpFor(got.reason, got.detail, helpCase, helpTime) ?? null),
  );
  return {
    decision: {
      allowed: got.allowed,
      reason: got.reason ?? null,
      detail: got.detail ?? null,
      issuer: got.issuer ?? null,
      ruleId: got.ruleId ?? null,
      passportIssuer: (got.passport as Obj | undefined)?.issuer ?? null,
      ...(given.freeNote ? {} : { note: got.note ?? null, log: made.lines.join('\n') }),
    },
    asked: made.asked,
    marked: made.marked,
  };
}

export function expected(given: Obj): Obj {
  const { allowed, reason, detail, issuer, ruleId, passport, note, log } = given.expect;
  const words = given.freeNote ? {} : { note, log };
  return {
    decision: { allowed, reason, detail, issuer, ruleId, passportIssuer: passport?.issuer ?? null, ...words },
    asked: given.asked,
    marked: given.replay ? [given.replay.key] : [],
  };
}
