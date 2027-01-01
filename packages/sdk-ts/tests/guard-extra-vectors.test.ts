/**
 * The agent card check, OpenAI tool calls, the Hasura webhook and the DID
 * revocation registry against the shared vectors the Python SDK made.
 */
import * as fs from 'fs';
import * as path from 'path';

import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

import { A2A_EXTENSION_URI, checkAgentCard, checkToolCall, HasuraWebhook, type Call } from '../src/guard';
import { readCard } from '../src/guard/cards';
import { AgentIdentity } from '../src';
import { sessionVars } from '../src/guard/hasura';
import { readToolCall } from '../src/guard/openai';
import { parsePyJson, PyFloat } from '../src/pycompat';
import { HTTPRevocationStore, RevocationRegistry } from '../src/revocation-registry';
import { expected, makeGuard, seen, type Made, type Obj } from './guard-vector-kit';

const read = (folder: string): Obj =>
  JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', folder, 'vector.json'), 'utf8'));

const cards = read('agent-card');
const calls = read('other-calls');
const registry = read('did-registry');

beforeEach(() => void vi.spyOn(console, 'error').mockImplementation(() => {}));
afterEach(() => void vi.useRealTimers());

const mine = (given: Obj): boolean => !given.notYet?.includes('typescript');

/** A case that another SDK does not give yet has only these three in `expect`. */
function compare(given: Obj, got: Obj): void {
  if (given.expect.ruleId === undefined) {
    const { allowed, reason, detail } = got.decision;
    expect({ allowed, reason, detail }).toEqual(given.expect);
    expect(got.marked).toEqual([]);
  } else {
    expect(got).toEqual(expected(given));
  }
}

describe('agent cards', () => {
  test('the extension is named as in every SDK', () => expect(A2A_EXTENSION_URI).toBe(cards.extension));

  for (const given of (cards.cases as Obj[]).filter(mine)) {
    test(given.name, async () => {
      const made = makeGuard(given);
      const got = await checkAgentCard(made.guard, JSON.parse(given.card), { singleUse: given.singleUse });
      compare(given, seen(given, made, got));
    });
  }

  for (const given of cards.digests as Obj[]) {
    test(`digest: ${given.name}`, () => {
      const { target, digest } = readCard(JSON.parse(given.card));
      expect({ target, digest }).toEqual({
        target: given.target,
        digest: given.digest,
      });
    });
  }

  for (const given of cards.signing as Obj[]) {
    test(`signing: ${given.name}`, async () => {
      const [d, x] = [given.seed, given.publicKey].map((key) => Buffer.from(key, 'base64').toString('base64url'));
      const agent = AgentIdentity.load(JSON.stringify({ kty: 'OKP', crv: 'Ed25519', d, x }), given.issuer);
      const signing = agent.signAgentCard(JSON.parse(given.card), {
        parentCredential: given.parentCredential ?? undefined,
        postQuantum: false,
      });
      if (given.error !== null) return expect(signing).rejects.toThrow(new Error(given.error));
      const signed: Obj = await signing;
      const entry = signed.capabilities?.extensions?.find?.((e: Obj) => e.uri === A2A_EXTENSION_URI);
      const place: Obj = entry?.params ?? signed;
      expect(place.vouchCredential.credentialSubject.intent).toEqual(given.intent);
      place.vouchCredential = { id: 'urn:example:credential' };
      expect(signed).toEqual(JSON.parse(given.signed));
    });
  }

  for (const given of cards.unreadable as Obj[]) {
    test(`unreadable: ${given.name}`, async () => {
      const made = makeGuard(given);
      expect((await checkAgentCard(made.guard, given.card)).allowed).toBe(false);
      let card: unknown;
      try {
        card = JSON.parse(given.card);
      } catch {
        return; // no card at all
      }
      if (typeof card === 'string') return; // the text of a good card, which is one form to give
      // A language that is given the card as an object cannot see a member named twice.
      let twice = false;
      try {
        parsePyJson(given.card, { uniqueMembers: true });
      } catch {
        twice = true;
      }
      if (twice) return;
      expect((await checkAgentCard(made.guard, card)).allowed).toBe(false);
    });
  }
});

describe('OpenAI tool calls', () => {
  const run = async (given: Obj): Promise<[Made, Obj, Call]> => {
    const made = makeGuard(given);
    const asked: Call[] = [];
    const check = made.guard.check.bind(made.guard);
    made.guard.check = (credential, call) => (asked.push(call), check(credential, call));
    const got = await checkToolCall(made.guard, given.toolCall, given.credential, {
      resource: given.resource ?? undefined,
      amount: given.amount ?? undefined,
    });
    return [made, seen(given, made, got), asked[0]];
  };

  for (const given of (calls.openai as Obj[]).filter(mine)) {
    test(given.name, async () => {
      const [, got, call] = await run(given);
      compare(given, got);
      if (given.call === null) return;
      const amount = call.amount as number | undefined;
      expect({
        action: call.action,
        resource: call.resource,
        ...(amount !== undefined && { amount: Number.isNaN(amount) ? null : amount }),
      }).toEqual(given.call);
      // The vector's JSON holds a whole number of 64 bits as the nearest double.
      const args = JSON.stringify(readToolCall(given.toolCall)?.args, (_k, v) => (typeof v === 'bigint' ? Number(v) : v));
      expect(JSON.parse(args)).toEqual(given.arguments);
    });
  }

  for (const given of calls.noFunction as Obj[]) {
    test(`no function: ${given.name}`, async () => {
      const made = makeGuard(given);
      expect((await checkToolCall(made.guard, given.toolCall, given.credential)).allowed).toBe(false);
      expect(made.marked).toEqual([]);
      expect(readToolCall(given.toolCall)).toBeUndefined();
    });
  }
});

describe('Hasura', () => {
  const pairs = (list: Array<[string, string]> | null | undefined) => list && Object.fromEntries(list);
  const roles = (given: Obj | null): Obj | undefined =>
    given
      ? {
          ...given,
          ...(given.didRoles && { didRoles: pairs(given.didRoles) }),
          ...(given.orgRoles && { orgRoles: pairs(given.orgRoles) }),
          ...(given.orgPrefixRoles && { orgPrefixRoles: pairs(given.orgPrefixRoles) }),
        }
      : undefined;

  for (const given of (calls.hasura as Obj[]).filter(mine)) {
    test(given.name, async () => {
      const made = makeGuard(given);
      let decision: any;
      const check = made.guard.check.bind(made.guard);
      made.guard.check = async (credential, call) => (decision = await check(credential, call));
      const webhook = new HasuraWebhook(made.guard, {
        resource: given.resource,
        header: given.header,
        roles: roles(given.roles),
      });
      const [ok, body] = await webhook.authenticate(given.headers);
      expect({ status: ok ? 200 : 401, body }).toEqual({ status: given.status, body: given.body });
      compare(given, seen(given, made, decision));
    });
  }

  for (const given of calls.sessions as Obj[]) {
    test(`session: ${given.name}`, () => {
      const passport = parsePyJson(given.passport) as Obj;
      expect(sessionVars(roles(given.roles) ?? {}, passport)).toEqual(given.session);
    });
  }
});

describe('the DID revocation registry', () => {
  const empty = new TextEncoder().encode('{"revocations":[]}');

  for (const given of registry.addresses as Obj[]) {
    test(`address: ${given.name}`, async () => {
      const urls: string[] = [];
      const store = new HTTPRevocationStore({ transport: async (url) => (urls.push(url), empty) });
      if (given.answer === 'refuse') await expect(store.isRevoked(given.did)).rejects.toThrow();
      else expect(await store.isRevoked(given.did)).toBe(false);
      expect(urls).toEqual(given.answer === 'ask' ? [given.url] : []);
    });
  }

  for (const given of (registry.lists as Obj[]).filter(mine)) {
    test(`list: ${given.name}`, async () => {
      vi.useFakeTimers({ toFake: ['Date'] });
      vi.setSystemTime(new Date(typeof given.now === 'number' ? given.now * 1000 : given.now));
      const store = new HTTPRevocationStore({
        transport: async () => {
          if (given.fetched === 'failed') throw new Error('the list could not be fetched');
          if (given.fetched === 'notFound') return null;
          const { text, b64, padTo } = given.list;
          let body = b64 !== undefined ? Buffer.from(b64, 'base64') : Buffer.from(text, 'utf8');
          if (padTo) body = Buffer.concat([body, Buffer.alloc(Math.max(0, padTo - body.length), ' ')]);
          return body;
        },
      });
      if (given.revoked === null) await expect(store.isRevoked(given.did)).rejects.toThrow();
      else expect(await store.isRevoked(given.did)).toBe(given.revoked);
    });
  }

  for (const given of registry.together as Obj[]) {
    test(`together: ${given.name}`, async () => {
      const asked: string[] = [];
      const store = (name: 'own' | 'domain') => ({
        isRevoked: async () => {
          asked.push(name);
          if (given[name] === null) throw new Error('no answer');
          return given[name];
        },
      });
      const both = new RevocationRegistry({ localStore: store('own') as any });
      (both as any).remote = store('domain');
      if (given.revoked === null) await expect(both.isRevoked('did:web:a.example')).rejects.toThrow();
      else expect(await both.isRevoked('did:web:a.example')).toBe(given.revoked);
      expect(asked).toEqual(given.asked);
    });
  }
});

// PyFloat is what parsePyJson gives for 5.0: a session digest keeps it apart from 5.
test('a session digest tells 5 from 5.0', () => {
  const of = (amount: unknown) =>
    sessionVars({}, { issuer: 'did:web:a.example', delegationChain: [], intent: { amount } })['X-Hasura-Vouch-Intent'];
  expect(of(new PyFloat(5))).not.toBe(of(5));
});
